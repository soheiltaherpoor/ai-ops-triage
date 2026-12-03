"""Command line: triage, redact, eval."""
import argparse
import json
import os
import sys

from . import __version__, context, evaluate, triage
from .backends import DEFAULT_KEY_ENV, BackendError, make_backend
from .redact import Redactor

DEFAULT_CASES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "eval", "cases")


def _read(path):
    if path in (None, "-"):
        return sys.stdin.read()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise SystemExit("error: cannot read %s: %s" % (path, exc.strerror))


def _backend_args(p):
    p.add_argument("--backend", choices=["heuristic", "ollama", "openai", "replay"], default="heuristic",
                   help="heuristic needs nothing; ollama and openai call a model (default: heuristic)")
    p.add_argument("--model", help="model name for ollama or openai")
    p.add_argument("--url", help="endpoint (ollama default: http://127.0.0.1:11434)")
    p.add_argument("--replay", help="file holding a recorded reply, for --backend replay")
    p.add_argument("--allow-remote", action="store_true",
                   help="allow an endpoint outside the local network (the redacted extract is sent there)")
    p.add_argument("--api-key-env", default=DEFAULT_KEY_ENV, help="environment variable holding the API key")
    p.add_argument("--timeout", type=int, default=120, help="seconds to wait for the model")


def _ips_default(ips, where):
    return ips or ("pseudonymize" if where == "remote" else "keep")


def cmd_triage(args):
    text = _read(args.file)
    if not text.strip():
        print("error: the input is empty", file=sys.stderr)
        return 2
    try:
        backend, where = make_backend(args.backend, args.model, args.url, args.replay,
                                      args.allow_remote, args.api_key_env, args.timeout)
        result = triage.run(text, backend, kind=args.kind, max_chars=args.max_chars,
                            ips=_ips_default(args.ips, where))
    except (BackendError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except triage.TriageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        sys.stdout.write(triage.to_markdown(result))
    return 0


def cmd_redact(args):
    r = Redactor(args.ips or "keep").redact(_read(args.file))
    sys.stdout.write(r.text)
    if r.text and not r.text.endswith("\n"):
        sys.stdout.write("\n")
    if args.report:
        print("redacted %d item(s): %s" % (r.total, ", ".join("%s x%d" % kv for kv in r.counts.items()) or "none"),
              file=sys.stderr)
    return 0


def cmd_eval(args):
    try:
        cases = evaluate.load_cases(args.cases)
        shared = None if args.replay_dir else make_backend(
            args.backend, args.model, args.url, args.replay, args.allow_remote, args.api_key_env, args.timeout)[0]

        def backend_for(case):
            if shared is not None:
                return shared
            replay = os.path.join(args.replay_dir, case["id"] + ".json")
            return make_backend(args.backend, args.model, args.url, replay,
                                args.allow_remote, args.api_key_env, args.timeout)[0]

        report = evaluate.run(cases, backend_for)
    except (evaluate.CaseError, BackendError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else evaluate.format_table(report))
    failed = []
    if report["leaks"]:
        failed.append("%d secret(s) leaked" % report["leaks"])
    if report["category_accuracy"] < args.min_category_accuracy:
        failed.append("category accuracy %.2f is below %.2f" % (report["category_accuracy"], args.min_category_accuracy))
    if report["mention_recall"] < args.min_mention_recall:
        failed.append("mention recall %.2f is below %.2f" % (report["mention_recall"], args.min_mention_recall))
    if report["valid_rate"] < args.min_valid_rate:
        failed.append("valid replies %.2f is below %.2f" % (report["valid_rate"], args.min_valid_rate))
    for reason in failed:
        print("FAIL: " + reason, file=sys.stderr)
    return 1 if failed else 0


def build_parser():
    p = argparse.ArgumentParser(prog="aiops_triage", description="Triage alerts and logs without leaking secrets.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    t = sub.add_parser("triage", help="summarize an alert payload or log")
    t.add_argument("file", nargs="?", help="input file; - or nothing reads stdin")
    t.add_argument("--kind", choices=["auto", "log", "alertmanager"], default="auto")
    t.add_argument("--format", choices=["markdown", "json"], default="markdown")
    t.add_argument("--max-chars", type=int, default=context.DEFAULT_MAX_CHARS, help="size limit of the extract sent to the model")
    t.add_argument("--ips", choices=["keep", "pseudonymize"],
                   help="replace IP addresses with stable names (default: keep for local models, pseudonymize for remote)")
    _backend_args(t)
    t.set_defaults(func=cmd_triage)

    r = sub.add_parser("redact", help="print the input with secrets removed; calls no model")
    r.add_argument("file", nargs="?")
    r.add_argument("--ips", choices=["keep", "pseudonymize"])
    r.add_argument("--report", action="store_true", help="print what was redacted to stderr")
    r.set_defaults(func=cmd_redact)

    e = sub.add_parser("eval", help="score a backend on the evaluation cases")
    e.add_argument("--cases", default=DEFAULT_CASES)
    e.add_argument("--format", choices=["table", "json"], default="table")
    e.add_argument("--replay-dir", help="directory of recorded replies named <case id>.json, for --backend replay")
    e.add_argument("--min-category-accuracy", type=float, default=0.0)
    e.add_argument("--min-mention-recall", type=float, default=0.0)
    e.add_argument("--min-valid-rate", type=float, default=1.0)
    _backend_args(e)
    e.set_defaults(func=cmd_eval)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)
