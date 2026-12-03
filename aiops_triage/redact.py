"""Remove secrets and personal data from text before anything else sees it.

Redaction is best effort. It is a list of patterns, not a proof: assume it can
miss something, and keep the model on a machine you trust when the data matters
(docs/decisions/0001). Every rule has a name; replacements read
``[REDACTED:<name>]`` so the text stays readable and the report can count them.

Running it twice changes nothing, which lets the output of a model be passed
through the same function.
"""
import ipaddress
import math
import re
from collections import OrderedDict

MARK = "[REDACTED:%s]"
_ALREADY = "[REDACTED"

# Values that are not secrets even under a secret-looking key.
_COUNTER_KEY = re.compile(
    r"(?i)(?:^|[_.-])(?:max|min|num|total|prompt|completion|input|output)[_.-]?tokens?$|tokens$|tokens?[_.-](?:count|limit|usage|used|total)"
)

_BORING = {"", "true", "false", "null", "none", "nil", "yes", "no", "0", "1", "n/a"}

_SECRET_WORDS = (
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|cookie|session[_-]?id|sst[_-]?auth|[_-]auth\b"
)

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]*(?:-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
)
_URL_CREDS = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)(?P<user>[^\s/:@]+):(?P<pw>[^\s/@]+)@")
_AUTH_HEADER = re.compile(
    r"(?i)(?P<head>\bauthorization\s*[:=]\s*[\"']?(?:bearer|basic|token)?\s*)(?P<val>[A-Za-z0-9._~+/=-]{8,})"
)
_BEARER = re.compile(r"(?i)\b(?P<head>bearer\s+)(?P<val>[A-Za-z0-9._~+/=-]{16,})")
_KV = re.compile(
    r"""(?ix)
    (?P<key>["']?[\w.-]*(?:%s)[\w.-]*["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<val>"[^"\n]*"|'[^'\n]*'|[^\s,;&"'}\]]+)
    """
    % _SECRET_WORDS
)
_EMAIL = re.compile(r"\b(?P<local>[A-Za-z0-9._%+-]+)@(?P<domain>[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD_SPACED = re.compile(r"\b[3-6]\d{3}(?P<sep>[ -])\d{4}(?P=sep)\d{4}(?P=sep)\d{4}\b")
_CARD_PLAIN = re.compile(r"\b[3-6]\d{15}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{32,}(?![A-Za-z0-9+/_=-])")

# Tokens with a recognisable shape need no key name in front of them.
_TOKEN_FORMATS = OrderedDict(
    [
        ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
        ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
        ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
        ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b")),
        ("payment-key", re.compile(r"\b(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}")),
        ("telegram-bot-token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
        ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ]
)

RULE_NAMES = (
    "private-key",
    "url-credentials",
    *_TOKEN_FORMATS.keys(),
    "auth-header",
    "secret-value",
    "email",
    "card-number",
    "high-entropy",
    "ip-address",
)


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def looks_like_random_token(s):
    if s.startswith(("/", "./", "~")) or "//" in s or _ALREADY in s:
        return False
    if not (re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"\d", s)):
        return False
    return entropy(s) >= 4.3


class Redaction:
    def __init__(self, text, counts):
        self.text = text
        self.counts = counts

    @property
    def total(self):
        return sum(self.counts.values())


class Redactor:
    """Redacts text. Keeps its IP mapping between calls, so a model's answer
    can be read against the same pseudonyms as the question."""

    def __init__(self, ips="keep"):
        if ips not in ("keep", "pseudonymize"):
            raise ValueError("ips must be 'keep' or 'pseudonymize'")
        self.ips = ips
        self._ip_names = {}

    def redact(self, text):
        counts = OrderedDict()

        def bump(name):
            counts[name] = counts.get(name, 0) + 1

        text = _PRIVATE_KEY.sub(lambda m: self._hit(bump, "private-key", MARK % "private-key"), text)
        text = _URL_CREDS.sub(
            lambda m: self._hit(bump, "url-credentials", m.group("scheme") + MARK % "url-credentials" + "@"), text
        )
        for name, rx in _TOKEN_FORMATS.items():
            text = rx.sub(lambda m, n=name: self._hit(bump, n, MARK % n), text)

        def auth(m):
            if m.group("val").startswith(_ALREADY):
                return m.group(0)
            return self._hit(bump, "auth-header", m.group("head") + MARK % "auth-header")

        text = _AUTH_HEADER.sub(auth, text)
        text = _BEARER.sub(auth, text)

        def kv(m):
            val = m.group("val")
            bare = val.strip("\"'")
            if bare.lower() in _BORING or bare.startswith(_ALREADY) or _COUNTER_KEY.search(m.group("key").strip("\"'")):
                return m.group(0)
            quote = val[0] if val[0] in "\"'" else ""
            return self._hit(bump, "secret-value", m.group("key") + m.group("sep") + quote + MARK % "secret-value" + quote)

        text = _KV.sub(kv, text)

        def email(m):
            if m.group("local").lower() == "git":
                return m.group(0)
            return self._hit(bump, "email", MARK % "email")

        text = _EMAIL.sub(email, text)

        def card(m):
            digits = re.sub(r"\D", "", m.group(0))
            return self._hit(bump, "card-number", MARK % "card-number") if luhn_ok(digits) else m.group(0)

        text = _CARD_SPACED.sub(card, text)
        text = _CARD_PLAIN.sub(card, text)

        def token(m):
            return self._hit(bump, "high-entropy", MARK % "high-entropy") if looks_like_random_token(m.group(0)) else m.group(0)

        text = _LONG_TOKEN.sub(token, text)

        if self.ips == "pseudonymize":
            text = _IPV4.sub(lambda m: self._ip(m.group(0), bump), text)
        return Redaction(text, counts)

    @staticmethod
    def _hit(bump, name, replacement):
        bump(name)
        return replacement

    def _ip(self, ip, bump):
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_unspecified:
            return ip
        if ip not in self._ip_names:
            self._ip_names[ip] = "ip-%d" % (len(self._ip_names) + 1)
        bump("ip-address")
        return self._ip_names[ip]


def redact(text, ips="keep"):
    return Redactor(ips).redact(text)
