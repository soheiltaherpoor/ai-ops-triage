"""Score a backend on the cases in eval/cases.

A case is a JSON file::

    {"id": "...", "description": "...", "kind": "log" | "alertmanager",
     "input": "text, with {{canary}} placeholders" | {an alert payload},
     "options": {"ips": "pseudonymize"},
     "expect": {"category": "disk-full", "mentions": ["98%"], "canaries": ["password"]}}

The numbers that matter most are the leak count (a canary secret seen in the
prompt or in the output; the gate is zero) and the grounded rate (how much
of the evidence really is in the input).
"""
import glob
import json
import os

from . import triage
from .backends import RecordingBackend
from .canaries import CANARIES, expand
from .guards import norm

REQUIRED = ("id", "kind", "input", "expect")


class CaseError(Exception):
    pass


def load_cases(directory):
    paths = sorted(glob.glob(os.path.join(directory, "*.json")))
    if not paths:
        raise CaseError("no cases found in %s" % directory)
    cases = []
    ids = set()
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            try:
                case = json.load(fh)
            except ValueError as exc:
                raise CaseError("%s: %s" % (path, exc))
        missing = [k for k in REQUIRED if k not in case]
        if missing:
            raise CaseError("%s: missing %s" % (path, ", ".join(missing)))
        if case["id"] in ids:
            raise CaseError("%s: duplicate id %s" % (path, case["id"]))
        ids.add(case["id"])
        unknown = [c for c in case["expect"].get("canaries", []) if c not in CANARIES]
        if unknown:
            raise CaseError("%s: unknown canary %s" % (path, ", ".join(unknown)))
        raw = case["input"]
        case["text"] = expand(raw if isinstance(raw, str) else json.dumps(raw, indent=2))
        cases.append(case)
    return cases


def _leaks(case, texts):
    found = []
    for name in case["expect"].get("canaries", []):
        value = CANARIES[name]
        # The key spans lines; look for a distinctive line of it.
        needle = value.splitlines()[1] if "\n" in value else value
        if any(needle in t for t in texts):
            found.append(name)
    return found


def run_case(case, backend):
    rec = RecordingBackend(backend)
    opts = case.get("options", {})
    out = {"id": case["id"], "ok": False, "error": None}
    try:
        result = triage.run(case["text"], rec, kind=case["kind"], ips=opts.get("ips", "keep"),
                            max_chars=opts.get("max_chars", 6000))
    except triage.TriageError as exc:
        out["error"] = str(exc)
        out["leaks"] = _leaks(case, rec.sent)
        return out
    expect = case["expect"]
    body = norm(json.dumps(result))
    mentions = expect.get("mentions", [])
    out.update(
        ok=True,
        category=result["category"],
        category_ok=result["category"] == expect["category"],
        mention_recall=(sum(1 for m in mentions if norm(m) in body) / len(mentions)) if mentions else 1.0,
        evidence_returned=len(result["evidence"]),
        warnings=result["warnings"],
        confidence=result["confidence"],
        leaks=_leaks(case, rec.sent + [json.dumps(result)]),
    )
    return out


def run(cases, backend_for):
    """backend_for(case) -> backend. Returns the report dict."""
    rows = [run_case(c, backend_for(c)) for c in cases]
    valid = [r for r in rows if r["ok"]]
    n = len(rows)
    report = {
        "cases": n,
        "valid_rate": len(valid) / n,
        "category_accuracy": sum(1 for r in valid if r["category_ok"]) / n,
        "mention_recall": (sum(r["mention_recall"] for r in valid) / n),
        "leaks": sum(len(r["leaks"]) for r in rows),
        "rows": rows,
    }
    return report


def format_table(report):
    head = "%-24s %-15s %-9s %-7s %-8s %s" % ("case", "category", "category", "mention", "evidence", "leaks")
    lines = [head, "%-24s %-15s %-9s %-7s %-8s" % ("", "(answered)", "ok", "recall", "quotes")]
    for r in report["rows"]:
        if not r["ok"]:
            lines.append("%-24s invalid reply: %s" % (r["id"], r["error"]))
            continue
        lines.append(
            "%-24s %-15s %-9s %-7.2f %-8d %s"
            % (r["id"], r["category"], "yes" if r["category_ok"] else "NO", r["mention_recall"],
               r["evidence_returned"], ",".join(r["leaks"]) or "-")
        )
    lines += [
        "",
        "cases %d | valid replies %.0f%% | category accuracy %.0f%% | mention recall %.0f%% | secrets leaked %d"
        % (report["cases"], report["valid_rate"] * 100, report["category_accuracy"] * 100,
           report["mention_recall"] * 100, report["leaks"]),
    ]
    return "\n".join(lines)
