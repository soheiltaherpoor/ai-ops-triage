import os
import re
import unittest

from aiops_triage import redact
from aiops_triage.categories import CATEGORIES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def repo_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for name in files:
            if not name.endswith(".pyc"):
                yield os.path.join(base, name)


class DocsTests(unittest.TestCase):
    def test_readme_links_resolve(self):
        text = read("README.md")
        for target in re.findall(r"\]\(((?!https?://)[^)#]+)", text):
            with self.subTest(target):
                self.assertTrue(os.path.exists(os.path.join(ROOT, target)), target)

    def test_every_adr_is_linked_from_the_readme(self):
        text = read("README.md")
        for name in os.listdir(os.path.join(ROOT, "docs", "decisions")):
            with self.subTest(name):
                self.assertIn("docs/decisions/" + name, text)

    def test_every_redaction_rule_is_documented(self):
        doc = read("docs", "redaction.md")
        for rule in redact.RULE_NAMES:
            with self.subTest(rule):
                self.assertIn("`%s`" % rule, doc)

    def test_readme_numbers_match_reality(self):
        import glob
        n_cases = len(glob.glob(os.path.join(ROOT, "eval", "cases", "*.json")))
        self.assertIn("%d incidents" % n_cases, read("README.md"))
        self.assertIn("%d cases" % n_cases, read("README.md"))
        self.assertGreater(len(CATEGORIES), 5)

    def test_demo_files_are_valid(self):
        import json
        json.loads(read("examples", "alertmanager.json"))


class CiTests(unittest.TestCase):
    def test_actions_are_pinned_to_major_versions(self):
        text = read(".github", "workflows", "ci.yml")
        self.assertIn("actions/checkout@v5", text)
        self.assertIn("actions/setup-python@v6", text)
        self.assertNotRegex(text, r"uses: [^\n@]+(@main|@master|\s*$)")

    def test_the_ci_eval_gate_matches_the_makefile(self):
        self.assertIn("make eval", read(".github", "workflows", "ci.yml"))
        self.assertIn("--min-category-accuracy 0.9", read("Makefile"))


class NoSecretsInTheRepo(unittest.TestCase):
    SHAPES = [
        r"gh[pousr]_[A-Za-z0-9]{36,}", r"github_pat_[A-Za-z0-9_]{50,}", r"glpat-[A-Za-z0-9_-]{20,}",
        r"xox[abprs]-[A-Za-z0-9-]{10,}", r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", r"[sr]k_live_[A-Za-z0-9]{16,}",
        r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n\s*[A-Za-z0-9+/=]{20,}",
    ]

    def test_no_complete_token_shaped_string_is_committed(self):
        for path in repo_files():
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except UnicodeDecodeError:
                continue
            for shape in self.SHAPES:
                with self.subTest(path=os.path.relpath(path, ROOT), shape=shape):
                    # This file holds the patterns themselves.
                    if path.endswith("test_consistency.py"):
                        continue
                    self.assertIsNone(re.search(shape, text))


if __name__ == "__main__":
    unittest.main()
