# Security policy

This tool sits between your logs and a language model, so the main risk is a secret reaching the model or an operator acting on a bad suggestion. What it does about each is described in the README and in `docs/redaction.md`; what it cannot do is listed there too.

Please report a redaction bypass (a secret shape that gets through), a way around the endpoint check, or a way to make the tool run something, privately through GitHub's "Report a vulnerability" button on the Security tab rather than in a public issue. A failing example with a fake secret is the most useful report.

Things to know before using it on real data:

- Redaction is best effort. Run `python -m aiops_triage redact < your.log` and read the result before pointing a remote model at anything.
- Use a local model (`--backend ollama`) for logs you would not paste into a public chat.
- The tool never executes a suggested step. Do not wire its output to automation that does.
- Keep API keys in the environment (`AIOPS_API_KEY`), never on the command line or in git.
