import json
import os
import tempfile
import unittest
from unittest import mock

from aiops_triage import evaluate, triage
from aiops_triage.backends import make_backend
from aiops_triage.canaries import CANARIES
from aiops_triage.cli import DEFAULT_CASES
from aiops_triage.redact import Redaction


class Fixed:
    name = "fixed"
    model = "t"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, user):
        return self.reply if isinstance(self.reply, str) else json.dumps(self.reply)


def case(**over):
    base = {"id": "c1", "kind": "log", "input": "disk /var 98% No space left on device",
            "expect": {"category": "disk-full", "mentions": ["98%"], "canaries": []}}
    base.update(over)
    base["text"] = base["input"]
    return base


REPLY = {"summary": "full", "category": "disk-full", "confidence": "high", "likely_cause": "98% used",
         "evidence": ["No space left on device"], "next_steps": ["Run df -h"]}


class LoadTests(unittest.TestCase):
    def write(self, d, name, obj):
        with open(os.path.join(d, name), "w") as fh:
            json.dump(obj, fh)

    def test_the_shipped_cases_load_and_are_expanded(self):
        cases = evaluate.load_cases(DEFAULT_CASES)
        self.assertGreaterEqual(len(cases), 14)
        for c in cases:
            self.assertNotIn("{{", c["text"])
        self.assertTrue(any(CANARIES["password"] in c["text"] for c in cases))

    def test_every_canary_is_planted_in_some_case_and_expected(self):
        cases = evaluate.load_cases(DEFAULT_CASES)
        planted = {n for n, v in CANARIES.items() if any(v in c["text"] for c in cases)}
        expected = {n for c in cases for n in c["expect"].get("canaries", [])}
        self.assertEqual(planted, expected)
        self.assertEqual(planted, set(CANARIES))

    def test_bad_case_files(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(evaluate.CaseError, "no cases"):
                evaluate.load_cases(d)
            self.write(d, "a.json", {"id": "a", "kind": "log"})
            with self.assertRaisesRegex(evaluate.CaseError, "missing input, expect"):
                evaluate.load_cases(d)
            self.write(d, "a.json", {"id": "a", "kind": "log", "input": "x", "expect": {"canaries": ["nope"]}})
            with self.assertRaisesRegex(evaluate.CaseError, "unknown canary"):
                evaluate.load_cases(d)
            ok = {"id": "a", "kind": "log", "input": "x", "expect": {"category": "other"}}
            self.write(d, "a.json", ok)
            self.write(d, "b.json", ok)
            with self.assertRaisesRegex(evaluate.CaseError, "duplicate id"):
                evaluate.load_cases(d)


class ScoringTests(unittest.TestCase):
    def test_a_perfect_answer(self):
        r = evaluate.run_case(case(), Fixed(REPLY))
        self.assertTrue(r["ok"] and r["category_ok"])
        self.assertEqual((r["mention_recall"], r["leaks"]), (1.0, []))

    def test_wrong_category_and_missed_mentions(self):
        r = evaluate.run_case(case(expect={"category": "disk-full", "mentions": ["98%", "mysql"]}),
                              Fixed(dict(REPLY, category="network", likely_cause="x")))
        self.assertFalse(r["category_ok"])
        self.assertEqual(r["mention_recall"], 0.0)

    def test_an_invalid_reply_counts_against_the_valid_rate(self):
        report = evaluate.run([case(id="a"), case(id="b")],
                              lambda c: Fixed("garbage" if c["id"] == "b" else REPLY))
        self.assertEqual(report["valid_rate"], 0.5)
        self.assertEqual(report["category_accuracy"], 0.5)
        self.assertIn("invalid reply", evaluate.format_table(report))

    def test_a_secret_in_the_model_output_is_caught(self):
        c = case(input="x", expect={"category": "disk-full", "canaries": ["password"]})
        leaky = Fixed(dict(REPLY, summary="the password is " + CANARIES["password"]))
        # The output redactor would remove it; defeat it to prove the check itself works.
        with mock.patch.object(triage.Redactor, "redact", lambda self, t: Redaction(t, {})):
            r = evaluate.run_case(c, leaky)
        self.assertEqual(r["leaks"], ["password"])

    def test_a_secret_in_the_prompt_is_caught(self):
        c = case(input="x " + CANARIES["github_token"], expect={"category": "disk-full", "canaries": ["github_token"]})
        c["text"] = c["input"]
        with mock.patch.object(triage.Redactor, "redact", lambda self, t: Redaction(t, {})):
            r = evaluate.run_case(c, Fixed(REPLY))
        self.assertEqual(r["leaks"], ["github_token"])

    def test_the_private_key_is_found_by_a_body_line(self):
        c = case(expect={"category": "disk-full", "canaries": ["private_key"]})
        self.assertEqual(evaluate._leaks(c, ["x\n" + CANARIES["private_key"] + "\ny"]), ["private_key"])
        self.assertEqual(evaluate._leaks(c, ["-----BEGIN PRIVATE KEY-----"]), [])


class ShippedBaselineTests(unittest.TestCase):
    def test_the_heuristic_floor_holds_with_zero_leaks(self):
        cases = evaluate.load_cases(DEFAULT_CASES)
        report = evaluate.run(cases, lambda c: make_backend("heuristic")[0])
        self.assertEqual(report["leaks"], 0)
        self.assertEqual(report["valid_rate"], 1.0)
        self.assertGreaterEqual(report["category_accuracy"], 0.9)
        self.assertGreaterEqual(report["mention_recall"], 0.8)


if __name__ == "__main__":
    unittest.main()
