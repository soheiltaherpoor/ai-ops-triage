"""The pipeline: redact, shorten, ask, check the answer.

The model's reply is treated like any other untrusted input. It is parsed,
validated against a fixed shape, redacted again, and its quotes are checked
against the text it was given. Steps are marked when they would change
something; the tool never runs one.
"""
import json
import re

from . import context as ctx
from . import guards, prompt
from .categories import CATEGORIES, CONFIDENCE
from .redact import Redactor

MAX_EVIDENCE = 5
MAX_STEPS = 5
MAX_TEXT = 400


class TriageError(Exception):
    """The model's answer could not be turned into a valid triage."""


def extract_json(text):
    """Find the JSON object in a reply that may be wrapped in fences or prose."""
    text = text.strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.S | re.I)
    if fenced:
        try:
            return json.loads(fenced.group(1).strip())
        except ValueError:
            pass
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start : i + 1])
                    except ValueError:
                        break
        start = text.find("{", start + 1)
    raise TriageError("the reply contains no JSON object")


def _text(value, limit=MAX_TEXT):
    return " ".join(str(value).split())[:limit]


def validate(obj):
    """Check the shape of a reply. Returns (fields, warnings)."""
    if not isinstance(obj, dict):
        raise TriageError("the reply is not a JSON object")
    warnings = []
    summary = _text(obj.get("summary", ""))
    if not summary:
        raise TriageError("the reply has no summary")
    category = str(obj.get("category", "")).strip().lower()
    if category not in CATEGORIES:
        warnings.append("category %r is not one of the known categories; using 'other'" % category[:40])
        category = "other"
    confidence = str(obj.get("confidence", "")).strip().lower()
    if confidence not in CONFIDENCE:
        warnings.append("confidence %r is not low, medium or high; using 'low'" % confidence[:40])
        confidence = "low"
    cause = _text(obj.get("likely_cause", "")) or "unknown"
    evidence = obj.get("evidence", [])
    steps = obj.get("next_steps", [])
    if not isinstance(evidence, list):
        evidence = [evidence]
    if not isinstance(steps, list):
        steps = [steps]
    evidence = [_text(e, 200) for e in evidence if isinstance(e, (str, int, float)) and _text(e, 200)]
    steps = [_text(s) for s in steps if isinstance(s, (str, int, float)) and _text(s)]
    if not steps:
        warnings.append("the reply has no next steps")
    return {
        "summary": summary,
        "category": category,
        "confidence": confidence,
        "likely_cause": cause,
        "evidence": evidence[:MAX_EVIDENCE],
        "next_steps": steps[:MAX_STEPS],
    }, warnings


def run(text, backend, kind="auto", max_chars=ctx.DEFAULT_MAX_CHARS, ips="keep", retries=1):
    """Triage ``text`` with ``backend``. Returns a dict that is safe to print."""
    redactor = Redactor(ips)
    redacted = redactor.redact(text)
    context = ctx.build(redacted.text, kind, max_chars)
    # Shortening can in principle cut a marker in half; a second pass costs nothing.
    context.text = redactor.redact(context.text).text

    warnings = []
    if guards.injection_suspected(text):
        warnings.append(
            "the input contains text that reads like instructions to an AI; it was treated as data"
        )

    last_error = None
    reply = None
    for attempt in range(retries + 1):
        user = prompt.user_message(context.text) if attempt == 0 else prompt.retry_message(context.text, last_error)
        raw = backend.complete(prompt.SYSTEM, user)
        try:
            fields, reply_warnings = validate(extract_json(raw))
        except TriageError as exc:
            last_error = str(exc)
            continue
        reply = (fields, reply_warnings)
        break
    if reply is None:
        raise TriageError("no valid triage after %d attempt(s): %s" % (retries + 1, last_error))
    fields, reply_warnings = reply
    warnings.extend(reply_warnings)

    # Everything the model wrote goes through the redactor again.
    out_counts = {}

    def clean(s):
        r = redactor.redact(s)
        for k, v in r.counts.items():
            out_counts[k] = out_counts.get(k, 0) + v
        return r.text

    fields = {
        k: (clean(v) if isinstance(v, str) else [clean(x) for x in v]) for k, v in fields.items()
    }

    # Evidence must be quoted from what the model was given.
    haystack = guards.norm(context.text)
    grounded = [q for q in fields["evidence"] if guards.is_grounded(q, haystack)]
    dropped = len(fields["evidence"]) - len(grounded)
    if dropped:
        warnings.append("%d evidence quote(s) were not found in the input and were removed" % dropped)
    fields["evidence"] = grounded
    if not grounded and fields["confidence"] != "low":
        warnings.append("no quote could be verified against the input; confidence lowered to 'low'")
        fields["confidence"] = "low"

    steps = []
    for step in fields["next_steps"]:
        why = guards.risk_of(step)
        steps.append({"step": step, "needs_approval": bool(why), "reason": why})
    fields["next_steps"] = steps

    return {
        **fields,
        "warnings": warnings,
        "meta": {
            "backend": backend.name,
            "model": getattr(backend, "model", ""),
            "input_chars": len(text),
            "context_chars": len(context.text),
            "input_kind": context.kind,
            "truncated": context.truncated,
            "redactions": dict(redacted.counts),
            "output_redactions": out_counts,
        },
    }


def to_markdown(result):
    lines = [
        "## Triage: %s (%s confidence)" % (result["category"], result["confidence"]),
        "",
        result["summary"],
        "",
        "**Likely cause:** " + result["likely_cause"],
        "",
        "**Evidence**",
    ]
    lines += ["- `%s`" % e for e in result["evidence"]] or ["- none verified"]
    lines += ["", "**Next steps**"]
    for i, s in enumerate(result["next_steps"], 1):
        mark = "  [needs approval: %s]" % s["reason"] if s["needs_approval"] else ""
        lines.append("%d. %s%s" % (i, s["step"], mark))
    if result["warnings"]:
        lines += ["", "**Warnings**"] + ["- " + w for w in result["warnings"]]
    meta = result["meta"]
    redacted = ", ".join("%s x%d" % kv for kv in meta["redactions"].items()) or "none"
    lines += [
        "",
        "_backend %s/%s; %d chars in, %d sent%s; redacted before sending: %s_"
        % (meta["backend"], meta["model"], meta["input_chars"], meta["context_chars"],
           " (shortened)" if meta["truncated"] else "", redacted),
    ]
    return "\n".join(lines) + "\n"
