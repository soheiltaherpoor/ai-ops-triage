import contextlib
import io
import json
import os
import tempfile
import unittest

from aiops_triage import cli
from aiops_triage.canaries import CANARIES, expand

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def run(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    old = cli.sys.stdin
    cli.sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 2
                if isinstance(exc.code, str):
                    err.write(exc.code)
    finally:
        cli.sys.stdin = old
    return code, out.getvalue(), err.getvalue()


LOG = expand("Dec 3 db1 mysqld: No space left on device\n/dev/sda1 100G 98G 2G 98% /var\n"
             "dsn mysql://app:{{dsn_password}}@192.0.2.5/db\n")


class TriageCommand(unittest.TestCase):
    def test_stdin_markdown(self):
        code, out, _ = run(["triage"], LOG)
        self.assertEqual(code, 0)
        self.assertIn("## Triage: disk-full", out)
        self.assertNotIn(CANARIES["dsn_password"], out)

    def test_json_output_from_a_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(LOG)
        try:
            code, out, _ = run(["triage", fh.name, "--format", "json"])
        finally:
            os.unlink(fh.name)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["category"], "disk-full")
        self.assertEqual(data["meta"]["backend"], "heuristic")

    def test_empty_input_and_missing_file(self):
        code, _, err = run(["triage"], "  \n")
        self.assertEqual((code, "empty" in err), (2, True))
        code, _, err = run(["triage", "/no/such/file"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_remote_endpoint_is_refused_without_the_flag(self):
        code, _, err = run(["triage", "--backend", "openai", "--model", "m", "--url", "https://api.example.com"], LOG)
        self.assertEqual(code, 2)
        self.assertIn("--allow-remote", err)

    def test_replay_backend_and_an_invalid_recording(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("not json")
        try:
            code, _, err = run(["triage", "--backend", "replay", "--replay", fh.name], LOG)
        finally:
            os.unlink(fh.name)
        self.assertEqual(code, 1)
        self.assertIn("no valid triage", err)


class RedactCommand(unittest.TestCase):
    def test_redacts_and_reports(self):
        code, out, err = run(["redact", "--report"], LOG)
        self.assertEqual(code, 0)
        self.assertNotIn(CANARIES["dsn_password"], out)
        self.assertIn("[REDACTED:url-credentials]", out)
        self.assertIn("url-credentials x1", err)

    def test_ip_pseudonyms(self):
        _, out, _ = run(["redact", "--ips", "pseudonymize"], "from 198.51.100.9 and 198.51.100.9 and 198.51.100.10\n")
        self.assertEqual(out.split(), ["from", "ip-1", "and", "ip-1", "and", "ip-2"])


class EvalCommand(unittest.TestCase):
    def test_default_cases_pass_the_ci_gate(self):
        code, out, _ = run(["eval", "--min-category-accuracy", "0.9", "--min-mention-recall", "0.8"])
        self.assertEqual(code, 0)
        self.assertIn("secrets leaked 0", out)

    def test_json_report(self):
        code, out, _ = run(["eval", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["cases"], 14)

    def test_a_gate_that_cannot_be_met_fails(self):
        code, _, err = run(["eval", "--min-mention-recall", "1.0"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL: mention recall", err)

    def test_bad_cases_directory(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, err = run(["eval", "--cases", d])
        self.assertEqual(code, 2)
        self.assertIn("no cases", err)

    def test_replay_dir_scores_recorded_replies(self):
        reply = {"summary": "s", "category": "disk-full", "confidence": "high", "likely_cause": "c",
                 "evidence": [], "next_steps": ["Run df -h"]}
        with tempfile.TemporaryDirectory() as cases, tempfile.TemporaryDirectory() as rec:
            for cid in ("a", "b"):
                with open(os.path.join(cases, cid + ".json"), "w") as fh:
                    json.dump({"id": cid, "kind": "log", "input": "disk full",
                               "expect": {"category": "disk-full" if cid == "a" else "dns"}}, fh)
                with open(os.path.join(rec, cid + ".json"), "w") as fh:
                    json.dump(reply, fh)
            code, out, err = run(["eval", "--cases", cases, "--backend", "replay", "--replay-dir", rec,
                                  "--min-category-accuracy", "1.0"])
        self.assertEqual(code, 1)
        self.assertIn("category accuracy 0.50", err)


class Misc(unittest.TestCase):
    def test_version_and_missing_command(self):
        code, out, _ = run(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "0.1.0")
        code, _, _ = run([])
        self.assertEqual(code, 2)

    def test_module_entry_point(self):
        import subprocess
        import sys
        p = subprocess.run([sys.executable, "-m", "aiops_triage", "redact"], input="password=hunter22x\n",
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(p.returncode, 0)
        self.assertIn("[REDACTED", p.stdout)


if __name__ == "__main__":
    unittest.main()
