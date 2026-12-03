import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from aiops_triage import backends
from aiops_triage.backends import BackendError, EgressError


class FakeModelServer:
    """A throwaway HTTP server that records requests and answers from a script."""

    def __init__(self, status=200, body=None, raw=None):
        outer = self
        self.requests = []
        self.status = status
        self.body = body
        self.raw = raw

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                outer.requests.append(
                    {"path": self.path, "headers": dict(self.headers), "json": json.loads(self.rfile.read(length))}
                )
                data = outer.raw if outer.raw is not None else json.dumps(outer.body).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class EndpointTests(unittest.TestCase):
    def test_local_endpoints(self):
        for url in ["http://127.0.0.1:11434", "http://localhost:11434", "http://10.1.2.3:8000",
                    "http://192.168.1.5", "http://ollama:11434", "http://[::1]:11434", "http://169.254.1.1"]:
            with self.subTest(url):
                self.assertTrue(backends.endpoint_is_local(url))

    def test_remote_endpoints(self):
        for url in ["https://api.example.com", "http://203.0.113.9", "https://llm.internal.example.org/v1"]:
            with self.subTest(url):
                self.assertFalse(backends.endpoint_is_local(url))

    def test_documentation_and_mapped_addresses(self):
        # is_private would call TEST-NET local; the guard must not.
        self.assertFalse(backends.endpoint_is_local("http://198.51.100.7"))
        self.assertFalse(backends.endpoint_is_local("http://[::ffff:203.0.113.9]"))
        self.assertTrue(backends.endpoint_is_local("http://[::ffff:10.0.0.5]"))
        self.assertTrue(backends.endpoint_is_local("http://[fd00::1]"))

    def test_remote_is_refused_unless_allowed_and_then_needs_https(self):
        with self.assertRaisesRegex(EgressError, "--allow-remote"):
            backends.check_endpoint("https://api.example.com", allow_remote=False)
        self.assertEqual(backends.check_endpoint("https://api.example.com", allow_remote=True), "remote")
        with self.assertRaisesRegex(EgressError, "plain http"):
            backends.check_endpoint("http://api.example.com", allow_remote=True)

    def test_bad_urls(self):
        with self.assertRaises(BackendError):
            backends.check_endpoint("ftp://example.com", True)
        with self.assertRaises(BackendError):
            backends.endpoint_is_local("http://")


class OllamaTests(unittest.TestCase):
    def test_request_shape_and_reply(self):
        with FakeModelServer(body={"message": {"role": "assistant", "content": "hello"}}) as srv:
            out = backends.OllamaBackend("llama3.2", srv.url).complete("SYS", "USER")
        self.assertEqual(out, "hello")
        req = srv.requests[0]
        self.assertEqual(req["path"], "/api/chat")
        sent = req["json"]
        self.assertEqual(sent["model"], "llama3.2")
        self.assertFalse(sent["stream"])
        self.assertEqual(sent["format"], "json")
        self.assertEqual(sent["options"], {"temperature": 0})
        self.assertEqual([m["role"] for m in sent["messages"]], ["system", "user"])

    def test_http_error_is_reported_without_echoing_secrets(self):
        with FakeModelServer(status=500, body={"error": "boom password=hunter2"}) as srv:
            with self.assertRaises(BackendError) as cm:
                backends.OllamaBackend("m", srv.url).complete("s", "u")
        self.assertIn("HTTP 500", str(cm.exception))
        self.assertNotIn("hunter2", str(cm.exception))

    def test_unexpected_shapes(self):
        with FakeModelServer(body={"nope": 1}) as srv:
            with self.assertRaisesRegex(BackendError, "unexpected reply shape"):
                backends.OllamaBackend("m", srv.url).complete("s", "u")
        with FakeModelServer(raw=b"not json") as srv:
            with self.assertRaisesRegex(BackendError, "did not answer with JSON"):
                backends.OllamaBackend("m", srv.url).complete("s", "u")

    def test_unreachable_server(self):
        with self.assertRaisesRegex(BackendError, "cannot reach"):
            backends.OllamaBackend("m", "http://127.0.0.1:1", timeout=2).complete("s", "u")


class OpenAICompatTests(unittest.TestCase):
    def test_key_goes_in_a_header_and_reply_is_read(self):
        body = {"choices": [{"message": {"content": "answer"}}]}
        with FakeModelServer(body=body) as srv:
            out = backends.OpenAICompatBackend("gpt-x", srv.url, api_key="k-123").complete("s", "u")
        self.assertEqual(out, "answer")
        req = srv.requests[0]
        self.assertEqual(req["path"], "/v1/chat/completions")
        self.assertEqual(req["headers"]["Authorization"], "Bearer k-123")
        self.assertEqual(req["json"]["temperature"], 0)

    def test_no_key_no_header(self):
        with FakeModelServer(body={"choices": [{"message": {"content": "a"}}]}) as srv:
            backends.OpenAICompatBackend("m", srv.url).complete("s", "u")
        self.assertNotIn("Authorization", srv.requests[0]["headers"])

    def test_bad_shape(self):
        with FakeModelServer(body={"choices": []}) as srv:
            with self.assertRaisesRegex(BackendError, "unexpected reply shape"):
                backends.OpenAICompatBackend("m", srv.url).complete("s", "u")


class FactoryTests(unittest.TestCase):
    def test_heuristic_needs_nothing(self):
        be, where = backends.make_backend("heuristic")
        self.assertEqual((be.name, where), ("heuristic", "local"))

    def test_replay(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            with open(path, "w") as fh:
                fh.write("recorded")
            be, _ = backends.make_backend("replay", replay=path)
            self.assertEqual(be.complete("s", "u"), "recorded")
        with self.assertRaisesRegex(BackendError, "--replay"):
            backends.make_backend("replay")

    def test_ollama_needs_a_model_and_defaults_to_loopback(self):
        with self.assertRaisesRegex(BackendError, "--model"):
            backends.make_backend("ollama")
        be, where = backends.make_backend("ollama", model="m")
        self.assertEqual((be.url, where), (backends.DEFAULT_OLLAMA_URL, "local"))

    def test_openai_checks_the_endpoint_and_reads_the_key_from_the_environment(self):
        with self.assertRaisesRegex(BackendError, "--model and --url"):
            backends.make_backend("openai", model="m")
        with self.assertRaises(EgressError):
            backends.make_backend("openai", model="m", url="https://api.example.com")
        os.environ["AIOPS_TEST_KEY"] = "secret-key"
        try:
            be, where = backends.make_backend("openai", model="m", url="https://api.example.com",
                                              allow_remote=True, api_key_env="AIOPS_TEST_KEY")
        finally:
            del os.environ["AIOPS_TEST_KEY"]
        self.assertEqual((be.api_key, where), ("secret-key", "remote"))

    def test_unknown_backend(self):
        with self.assertRaisesRegex(BackendError, "unknown backend"):
            backends.make_backend("magic")


class RecordingTests(unittest.TestCase):
    def test_everything_sent_is_kept(self):
        rec = backends.RecordingBackend(backends.make_backend("heuristic")[0])
        rec.complete("SYSTEM", "<incident>\nx\n</incident>")
        self.assertEqual(len(rec.sent), 1)
        self.assertIn("SYSTEM", rec.sent[0])


if __name__ == "__main__":
    unittest.main()
