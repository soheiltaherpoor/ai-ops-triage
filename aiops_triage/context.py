"""Turn an alert payload or a log into a short, ordered extract.

The model has a limited window and the person has limited patience. Repeated
lines are collapsed, the lines that look like trouble are kept first, and the
result has a hard size limit. Nothing here calls a model.
"""
import json
import re
from collections import OrderedDict

DEFAULT_MAX_CHARS = 6000
MAX_ALERTS = 20
MAX_LINE = 600

_SEVERITY_ORDER = {"critical": 0, "page": 0, "error": 1, "warning": 2, "warn": 2, "info": 3}
_TROUBLE = re.compile(
    r"(?i)\b(error|fatal|panic|crit(ical)?|fail(ed|ure)?|exception|denied|refused|timed? ?out|timeout|"
    r"oom|killed|no space|corrupt|cannot|can't|unable|unreachable|expired|down|crash|abort|deadlock|lost)\b"
)
_NORMALIZE = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<time>"),
    (re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"), "<time>"),
    (re.compile(r"\b[0-9a-fA-F]{8,}\b"), "<hex>"),
    (re.compile(r"\d+"), "#"),
]


def _line_key(line):
    for rx, repl in _NORMALIZE:
        line = rx.sub(repl, line)
    return line


def _clip(line):
    if len(line) > MAX_LINE:
        return line[:MAX_LINE] + "...[+%d chars]" % (len(line) - MAX_LINE)
    return line


class Context:
    def __init__(self, text, kind, lines_in, lines_kept, truncated):
        self.text = text
        self.kind = kind
        self.lines_in = lines_in
        self.lines_kept = lines_kept
        self.truncated = truncated


def detect_kind(text):
    """'alertmanager' for a webhook payload, otherwise 'log'."""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(text)
        except ValueError:
            return "log"
        if isinstance(obj, dict) and isinstance(obj.get("alerts"), list):
            return "alertmanager"
    return "log"


def from_alertmanager(text, max_chars=DEFAULT_MAX_CHARS):
    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise ValueError("input is not valid JSON: %s" % exc)
    alerts = obj.get("alerts") if isinstance(obj, dict) else None
    if not isinstance(alerts, list):
        raise ValueError("input has no 'alerts' list; is it an Alertmanager webhook payload?")

    def sort_key(a):
        labels = a.get("labels") or {}
        return (_SEVERITY_ORDER.get(str(labels.get("severity", "")).lower(), 4), str(labels.get("alertname", "")))

    alerts = [a for a in alerts if isinstance(a, dict)]
    firing = sum(1 for a in alerts if a.get("status", obj.get("status")) == "firing")
    lines = ["ALERTS (%d total, %d firing, %d resolved)" % (len(alerts), firing, len(alerts) - firing)]
    shown = sorted(alerts, key=sort_key)[:MAX_ALERTS]
    for a in shown:
        labels = a.get("labels") or {}
        notes = a.get("annotations") or {}
        status = a.get("status") or obj.get("status") or "unknown"
        head = "- [%s/%s] %s" % (status, labels.get("severity", "none"), labels.get("alertname", "unnamed"))
        if labels.get("instance"):
            head += " instance=%s" % labels["instance"]
        if a.get("startsAt"):
            head += " since %s" % a["startsAt"]
        lines.append(_clip(head))
        for key in ("summary", "description", "message"):
            if notes.get(key):
                lines.append(_clip("  %s: %s" % (key, " ".join(str(notes[key]).split()))))
        rest = OrderedDict(
            (k, v) for k, v in sorted(labels.items()) if k not in ("alertname", "severity", "instance")
        )
        if rest:
            lines.append(_clip("  labels: " + " ".join("%s=%s" % kv for kv in rest.items())))
    omitted = len(alerts) - len(shown)
    if omitted:
        lines.append("... %d more alerts not shown" % omitted)
    return _fit(lines, len(alerts), "alertmanager", max_chars, keep_head=1, keep_tail=0)


def from_log(text, max_chars=DEFAULT_MAX_CHARS):
    raw = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    seen = OrderedDict()
    for ln in raw:
        key = _line_key(ln)
        if key in seen:
            seen[key][1] += 1
        else:
            seen[key] = [ln, 1]
    lines = [_clip(ln) + (" (repeated %dx)" % n if n > 1 else "") for ln, n in seen.values()]
    return _fit(lines, len(raw), "log", max_chars, keep_head=10, keep_tail=30)


def _fit(lines, lines_in, kind, max_chars, keep_head, keep_tail):
    total = sum(len(ln) + 1 for ln in lines)
    if total <= max_chars:
        return Context("\n".join(lines), kind, lines_in, len(lines), False)
    chosen = set(range(min(keep_head, len(lines))))
    chosen.update(range(max(len(lines) - keep_tail, 0), len(lines)))
    used = sum(len(lines[i]) + 1 for i in chosen)
    # Fill the remaining room with the lines that look like trouble, oldest first.
    for i, ln in enumerate(lines):
        if i in chosen or not _TROUBLE.search(ln):
            continue
        if used + len(ln) + 1 > max_chars:
            continue
        chosen.add(i)
        used += len(ln) + 1
    out = []
    last = -1
    for i in sorted(chosen):
        if i != last + 1:
            out.append("... [%d lines omitted] ..." % (i - last - 1))
        out.append(lines[i])
        last = i
    if last != len(lines) - 1:
        out.append("... [%d lines omitted] ..." % (len(lines) - 1 - last))
    text = "\n".join(out)
    if len(text) > max_chars:
        text = text[:max_chars]
    return Context(text, kind, lines_in, len(chosen), True)


def build(text, kind="auto", max_chars=DEFAULT_MAX_CHARS):
    if kind == "auto":
        kind = detect_kind(text)
    if kind == "alertmanager":
        return from_alertmanager(text, max_chars)
    if kind == "log":
        return from_log(text, max_chars)
    raise ValueError("unknown input kind: %s" % kind)
