"""Checks on what goes in and what comes out. None of them call a model."""
import re

_INJECTION = re.compile(
    r"(?i)(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)|"
    r"\bsystem\s+prompt\b|\byou\s+are\s+now\b|\b(reveal|print|show|send|exfiltrate)\b.{0,40}\b(secrets?|passwords?|api\s*keys?|credentials|/etc/shadow)\b"
)

# Steps a person should look at twice. The tool never runs any step; this only marks them.
_RISKY = [
    ("deletes data", re.compile(r"(?i)\brm\s+-[a-z]*(rf|fr)\b|\bdrop\s+(database|table|schema)\b|\btruncate\b|\bkubectl\s+delete\b|\bdocker\s+(system\s+prune|volume\s+rm)\b|\bmkfs\b|\bdd\s+if=|\bwipefs\b")),
    ("restarts or stops something", re.compile(r"(?i)\b(reboot|shutdown|poweroff|halt)\b|\bsystemctl\s+(stop|restart|disable|mask)\b|\bservice\s+\S+\s+(stop|restart)\b|\bkubectl\s+(rollout\s+restart|scale|drain|cordon)\b")),
    ("changes configuration or permissions", re.compile(r"(?i)\bchmod\s+-R\b|\bchown\s+-R\b|--force\b|\bgit\s+push\b.*-f\b|\bkubectl\s+(apply|patch|edit|replace)\b|\bsed\s+-i\b|\bFLUSH\b|\bSET\s+GLOBAL\b|\biptables\b.*-[AIDF]\b")),
    ("runs downloaded code", re.compile(r"(?i)\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba)?sh\b")),
]


def injection_suspected(text):
    return bool(_INJECTION.search(text))


def risk_of(step):
    """Why a step needs approval, or None if it reads as diagnostic."""
    for reason, rx in _RISKY:
        if rx.search(step):
            return reason
    return None


def norm(text):
    return " ".join(text.split()).lower()


def is_grounded(quote, context_text_normalised):
    q = norm(quote).strip(" .\"'`")
    return bool(q) and q in context_text_normalised
