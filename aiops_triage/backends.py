"""Where the prompt goes: a local model, an OpenAI-compatible server, a file, or rules.

Every backend has ``complete(system, user) -> str``. Only the network backends
need the endpoint check: the tool refuses to send an extract off the local
network unless asked to (docs/decisions/0001).
"""
import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .heuristic import HeuristicBackend
from .redact import redact

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_KEY_ENV = "AIOPS_API_KEY"
MAX_REPLY_BYTES = 1_000_000


class BackendError(Exception):
    """The model could not be reached or answered with an error."""


class EgressError(BackendError):
    """The endpoint is not on the local network and --allow-remote was not given."""


# Only these count as "the local network". ipaddress.is_private is deliberately not used: it also
# covers documentation and reserved ranges, which are not somewhere a redacted extract may go.
_LOCAL_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def endpoint_is_local(url):
    """True for localhost, loopback, private and link-local addresses, and single-label
    host names (a compose service name such as ``ollama``)."""
    host = urllib.parse.urlsplit(url).hostname
    if not host:
        raise BackendError("not a valid URL: %s" % url)
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_link_local or any(addr in net for net in _LOCAL_NETS)


def check_endpoint(url, allow_remote, has_key=False):
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ("http", "https"):
        raise BackendError("the endpoint must be http or https: %s" % url)
    if endpoint_is_local(url):
        return "local"
    if not allow_remote:
        raise EgressError(
            "%s is not on the local network; the redacted extract would leave it. "
            "Pass --allow-remote if that is what you want." % url
        )
    if scheme != "https":
        raise EgressError("refusing to send data to a remote endpoint over plain http: %s" % url)
    return "remote"


def _post_json(url, payload, headers, timeout):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = exc.read(300).decode("utf-8", "replace")
        raise BackendError("%s answered HTTP %d: %s" % (url, exc.code, redact(detail).text))
    except (urllib.error.URLError, OSError) as exc:
        raise BackendError("cannot reach %s: %s" % (url, getattr(exc, "reason", exc)))
    if len(raw) > MAX_REPLY_BYTES:
        raise BackendError("the reply from %s is larger than %d bytes" % (url, MAX_REPLY_BYTES))
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise BackendError("%s did not answer with JSON" % url)


class OllamaBackend:
    name = "ollama"

    def __init__(self, model, url=DEFAULT_OLLAMA_URL, timeout=120):
        self.model = model
        self.url = url.rstrip("/")
        self.timeout = timeout

    def complete(self, system, user):
        data = _post_json(
            self.url + "/api/chat",
            {
                "model": self.model,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            },
            {},
            self.timeout,
        )
        try:
            return data["message"]["content"]
        except (KeyError, TypeError):
            raise BackendError("unexpected reply shape from %s" % self.url)


class OpenAICompatBackend:
    name = "openai"

    def __init__(self, model, url, api_key=None, timeout=120):
        self.model = model
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def complete(self, system, user):
        headers = {"Authorization": "Bearer " + self.api_key} if self.api_key else {}
        data = _post_json(
            self.url + "/v1/chat/completions",
            {
                "model": self.model,
                "temperature": 0,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            },
            headers,
            self.timeout,
        )
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise BackendError("unexpected reply shape from %s" % self.url)


class ReplayBackend:
    """Returns a recorded reply. Lets tests and demos exercise the checks on
    answers a real model once gave, including bad ones."""

    name = "replay"
    model = "recorded"

    def __init__(self, path):
        with open(path, encoding="utf-8") as fh:
            self.reply = fh.read()

    def complete(self, system, user):
        return self.reply


class RecordingBackend:
    """Wraps a backend and keeps everything sent to it, for the leak check."""

    def __init__(self, inner):
        self.inner = inner
        self.name = inner.name
        self.model = getattr(inner, "model", "")
        self.sent = []

    def complete(self, system, user):
        self.sent.append(system + "\n" + user)
        return self.inner.complete(system, user)


def make_backend(kind, model=None, url=None, replay=None, allow_remote=False, api_key_env=DEFAULT_KEY_ENV, timeout=120):
    """Build a backend and run the endpoint check. Returns (backend, where) with
    where in {'local', 'remote'}."""
    if kind == "heuristic":
        return HeuristicBackend(), "local"
    if kind == "replay":
        if not replay:
            raise BackendError("--replay FILE is required for the replay backend")
        return ReplayBackend(replay), "local"
    if kind == "ollama":
        if not model:
            raise BackendError("--model is required (for example --model llama3.2)")
        url = url or DEFAULT_OLLAMA_URL
        return OllamaBackend(model, url, timeout), check_endpoint(url, allow_remote)
    if kind == "openai":
        if not model or not url:
            raise BackendError("--model and --url are required for an OpenAI-compatible server")
        key = os.environ.get(api_key_env) or None
        where = check_endpoint(url, allow_remote, has_key=bool(key))
        return OpenAICompatBackend(model, url, key, timeout), where
    raise BackendError("unknown backend: %s" % kind)
