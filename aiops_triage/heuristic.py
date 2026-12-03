"""A rule-based stand-in for a model.

It reads the same prompt a model would and returns the same JSON, using
keyword rules. It exists for three reasons: the tool works offline, CI can run
the whole pipeline without a model, and its score on the evaluation set is the
floor a real model has to beat to be worth running. It was written while
looking at the evaluation cases, so its score is a regression guard, not a
benchmark (docs/decisions/0003).
"""
import json
import re

from .categories import CATEGORIES

# category -> list of (pattern, weight). Weight 2 marks a line that is hard to
# misread; weight 1 marks a hint.
RULES = {
    "disk-full": [
        (r"no space left on device|\bENOSPC\b|disk (is )?full|filesystem .*(full|out of space)|write failed.*(space|disk)|\b(9[5-9]|100)%\s+full\b", 2),
        (r"\b(9[5-9]|100)%\s|\buse%|DiskSpaceLow|FilesystemSpaceFillingUp|FilesystemAlmostOutOfSpace|disk space", 1),
    ],
    "out-of-memory": [
        (r"out of memory|oom[-_ ]?kill|oomkilled|killed process \d+|cannot allocate memory|OutOfMemoryError|memory cgroup out of memory", 2),
        (r"MemoryHigh|memory usage|swap|\bRSS\b", 1),
    ],
    "certificate": [
        (r"certificate (has )?expired|x509:|certificate verify failed|unable to get local issuer|NET::ERR_CERT|ssl.*handshake", 2),
        (r"cert(ificate)? .*expir|SSLCert|CertExpir|ssl_earliest_cert_expiry|\btls\b", 1),
    ],
    "database": [
        (r"deadlock found|too many connections|lock wait timeout|slave_io_running|seconds_behind|replication (lag|error|stopped)|non-primary|safe_to_bootstrap|\bwsrep\b|galera|can't connect to mysql|sorry, too many clients|SQLSTATE", 2),
        (r"mysql|mysqld|postgres|innodb|mariadb|percona|\bpxc\b|database", 1),
    ],
    "dns": [
        (r"temporary failure in name resolution|no such host|\bNXDOMAIN\b|\bSERVFAIL\b|name or service not known|could not resolve host|lookup .* on .*:53|dns (lookup|resolution) (failed|timed out)", 2),
        (r"\bdns\b|resolver|resolv\.conf", 1),
    ],
    "network": [
        (r"no route to host|network is unreachable|connection reset by peer|i/o timeout|packet loss|link (is )?down|netwatch|bgp.*(down|idle)|interface .* down", 2),
        (r"connection timed out|retransmit|unreachable|\bicmp\b|latency to|route", 1),
    ],
    "service-down": [
        (r"connection refused|crashloopbackoff|back-off restarting failed container|exited with code [1-9]|no (healthy upstream|server is available)|503 service unavailable|all backends? (are )?down|failed to start|instancedown|targetdown|service (is )?(down|unavailable)", 2),
        (r"\bdown\b|restarting|unavailable|not ready|health check", 1),
    ],
    "performance": [
        (r"slow query|highlatency|higherrorrate|highcpu|cputhrottling|load average|response time|p99|queue (is )?full|saturat", 2),
        (r"latency|took \d+(\.\d+)?\s?(ms|s)\b|throttl|backlog", 1),
    ],
    "authentication": [
        (r"authentication failed|failed password|invalid user|access denied|permission denied|401 unauthorized|403 forbidden|invalid (credentials|token|password)|login failed|too many failed|token (has )?expired", 2),
        (r"unauthorized|forbidden|\bauth\b|\bpam\b|sudo:", 1),
    ],
    "configuration": [
        (r"syntax error|parse error|yaml:|unmarshal|configuration (file )?(test|check|reload) failed|config(uration)? .*(invalid|failed)|imagepullbackoff|errimagepull|manifest unknown|environment variable .*(not set|required)|unknown (directive|option|key)", 2),
        (r"\bconfig\b|configuration|\.conf\b|\.ya?ml\b", 1),
    ],
}

_COMPILED = {
    cat: [(re.compile(rx, re.I), w) for rx, w in rules] for cat, rules in RULES.items()
}

STEPS = {
    "disk-full": [
        "Check which filesystem is full: df -h, then df -i for inodes.",
        "Find what grew: du -xh --max-depth=2 on the full mount, largest first.",
        "Look for runaway logs, old backups or unrotated files before deleting anything.",
    ],
    "out-of-memory": [
        "Confirm which process was killed: dmesg -T | grep -i oom, or the container's last state.",
        "Compare the process's memory limit with its real usage over the last day.",
        "Check for a recent deploy or traffic change that explains the growth.",
    ],
    "certificate": [
        "Check the expiry and chain the service really presents: openssl s_client -connect HOST:443 -servername HOST.",
        "Find the renewal job and its last log; confirm it ran and where the new file went.",
        "Check that every service using the certificate reloaded after renewal.",
    ],
    "database": [
        "Check cluster and replication state on every node (SHOW STATUS LIKE 'wsrep%' or SHOW REPLICA STATUS).",
        "Read the database error log around the first error, not the last.",
        "Check connection counts against max_connections and look for long-running transactions.",
    ],
    "dns": [
        "Query the failing name from the affected host with dig against each configured resolver.",
        "Check /etc/resolv.conf or the cluster DNS service and its recent logs.",
        "Check whether only one name fails or every name does.",
    ],
    "network": [
        "Test the path from the affected host: ping and traceroute to the failing address.",
        "Check interface and link state at both ends, then the firewall counters on the route.",
        "Look for a change on the network device around the first failure.",
    ],
    "service-down": [
        "Check the service's own status and last exit reason (systemctl status, or kubectl describe pod).",
        "Read the first error after the last successful start, not only the restart loop.",
        "Check what the service depends on (database, upstream, config) and whether that is reachable.",
    ],
    "performance": [
        "Compare latency and error rate with the previous day to see whether this is new.",
        "Check CPU, memory, I/O wait and connection counts on the slow component.",
        "Look at the slowest requests or queries in the window for a common cause.",
    ],
    "authentication": [
        "Check whether the failures come from one source address or many.",
        "Confirm the account or token involved still exists and has not expired.",
        "Look at the auth log for the first failure and anything that changed just before it.",
    ],
    "configuration": [
        "Read the exact line the parser complains about and the file it came from.",
        "Compare the running config with the last known good version in version control.",
        "Validate the config with the service's own test command before reloading.",
    ],
    "other": [
        "Collect more context: the first error in the window, and what changed just before it.",
    ],
}

_INCIDENT = re.compile(r"<incident>\n(.*?)\n</incident>", re.S)


def classify(context_text):
    """Return (category, score, runner_up_score, quotes).

    A line that matches a strong rule is worth 2. Lines that only match a hint
    are worth 1 each, capped at 2 per category, so a log full of the word
    "mysqld" cannot outvote a line that says the disk is full.
    """
    lines = context_text.splitlines()
    scores = {}
    quotes = {}
    for cat, rules in _COMPILED.items():
        strong, weak, found = 0, 0, []
        for line in lines:
            best, where = 0, 0
            for rx, weight in rules:
                m = rx.search(line)
                if m and weight > best:
                    best, where = weight, m.start()
            if best == 2:
                strong += 1
                found.append((0, line, where))
            elif best == 1:
                weak += 1
                found.append((1, line, where))
        score = 2 * strong + min(weak, 2)
        if score:
            scores[cat] = score
            quotes[cat] = [(ln, pos) for _, ln, pos in sorted(found, key=lambda f: f[0])]
    if not scores:
        return "other", 0, 0, []
    order = sorted(scores, key=lambda c: (-scores[c], CATEGORIES.index(c)))
    top = order[0]
    runner = scores[order[1]] if len(order) > 1 else 0
    return top, scores[top], runner, quotes[top]


def triage_text(context_text):
    cat, score, runner, matched = classify(context_text)
    if score < 2:
        cat = "other"
    if cat == "other":
        confidence = "low"
    elif score >= 5 and runner * 2 <= score:
        confidence = "high"
    elif score >= 3 and runner < score:
        confidence = "medium"
    else:
        confidence = "low"
    evidence = []
    for line, pos in matched:
        # A window around the match, so a long line still shows the part that matched.
        start = max(0, pos - 60)
        if start:
            # Do not start in the middle of a word.
            gap = line.find(" ", start, pos)
            start = gap + 1 if gap != -1 else pos
        quote = line[start:][:200].strip()
        if quote and quote not in evidence:
            evidence.append(quote)
        if len(evidence) == 3:
            break
    if cat == "other":
        summary = "The extract does not match a known failure pattern."
        cause = "unknown"
    else:
        summary = "The extract looks like a %s problem (%d matching line%s)." % (
            cat, len(matched), "" if len(matched) == 1 else "s")
        cause = "Lines in the extract match known %s patterns; the root cause needs a person to confirm." % cat
    return {
        "summary": summary,
        "category": cat,
        "confidence": confidence,
        "likely_cause": cause,
        "evidence": evidence,
        "next_steps": STEPS[cat],
    }


class HeuristicBackend:
    name = "heuristic"
    model = "rules"

    def complete(self, system, user):
        m = _INCIDENT.search(user)
        return json.dumps(triage_text(m.group(1) if m else user))
