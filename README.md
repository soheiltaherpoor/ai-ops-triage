# ai-ops-triage

[![CI](https://github.com/soheiltaherpoor/ai-ops-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/soheiltaherpoor/ai-ops-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Turns an Alertmanager payload or a log extract into a short triage note (category, likely cause, quoted evidence, safe next steps) with a language model in the loop and secrets kept out of it. Every prompt is redacted first, every answer is validated and re-redacted, every quote is checked against the input, and nothing it suggests is ever executed. An evaluation set plants fake secrets in 14 incidents and fails CI if any of them reaches a prompt or an answer.

Python standard library only. Works offline with a rule-based baseline, and with a local model (Ollama) or any OpenAI-compatible endpoint.

## Why

On-call people already paste logs into chat assistants. That is useful and it leaks: connection strings, tokens in headers, customer emails, internal IPs. The second problem is trust: a model that answers fluently is not necessarily right, and a model reading attacker-controlled log lines can be told what to say. This repository is a small, testable answer to both: a pipeline whose guarantees are checked by tests rather than promised in a README.

## How it fits together

```mermaid
flowchart LR
    in([alert JSON or log]) --> red[redact]
    red --> ctx[shorten: dedupe, keep head, tail and trouble lines]
    ctx --> red2[redact again]
    red2 --> be{{backend}}
    be -->|heuristic| h[offline rules]
    be -->|ollama| o[local model]
    be -->|openai| r[OpenAI-compatible, needs --allow-remote if not local]
    h --> val[parse and validate JSON]
    o --> val
    r --> val
    val --> out[redact the answer again]
    out --> g[check quotes exist in the input, flag risky steps]
    g --> md([markdown or JSON])
```

- **Redact first.** The model only ever sees the redacted extract. [Rules](docs/redaction.md) cover private keys, URL credentials, common token formats, auth headers, `password=` style pairs, emails, card numbers, high-entropy strings and, optionally, IP addresses.
- **The endpoint is checked.** A model URL outside the local network is refused unless you pass `--allow-remote`, and a remote one must use https.
- **The answer is untrusted.** It must be JSON in a fixed shape with a known category. Quotes that are not in the input are dropped and confidence is lowered. Anything that looks like a secret is redacted again.
- **Nothing runs.** Next steps that delete, restart, change configuration or run downloaded code are marked `needs approval`. The tool has no code path that executes a step.
- **Input is data.** The system prompt says so, and text in the input that looks like instructions to an AI is reported as a warning.

## Try it

```sh
python3 -m aiops_triage triage examples/disk-full.log                 # offline baseline, no model
python3 -m aiops_triage triage examples/alertmanager.json --format json
python3 -m aiops_triage redact --report < examples/disk-full.log      # see exactly what a model would receive
python3 -m aiops_triage eval                                          # score a backend on the 14 cases
```

With a local model:

```sh
docker compose -f examples/compose.ollama.yaml up -d
docker compose -f examples/compose.ollama.yaml exec ollama ollama pull llama3.2
python3 -m aiops_triage triage examples/disk-full.log --backend ollama --model llama3.2
```

With a hosted OpenAI-compatible API (the redacted extract leaves your network, so say so explicitly; IP addresses are pseudonymised by default for remote endpoints):

```sh
export AIOPS_API_KEY=...   # read from the environment, never from an argument
python3 -m aiops_triage triage app.log --backend openai --model MODEL --url https://api.example.com --allow-remote
```

Exit codes: `0` ok, `1` no valid triage (or an evaluation gate failed), `2` usage, input or backend error.

To use it from an alert pipeline, run `triage --format json` on the payload and post the result; this repository deliberately has no webhook server of its own.

## How it was tested

`make test` runs the unit tests, including a real HTTP server standing in for Ollama and an OpenAI-compatible API, so the request shapes, headers and error paths are exercised without a model.

`make eval` runs 14 incidents (disk full, OOM kill, expiring certificate, Galera non-primary, DNS failure, network unreachable, crash loop, HAProxy backend down, slow queries, SSH brute force, bad nginx config, a prompt-injection attempt, a noisy log, and one vague line) with fake secrets planted in them. Each case checks the category, that the answer mentions the facts that matter, and that no planted secret appears in any prompt sent or in the output. CI fails on a single leak. The fake secrets are assembled from fragments at run time, so the repository never contains a complete token-shaped string; a test scans the repository to keep it that way. A test also breaks the redactor on purpose to prove the leak check can fail.

Current offline baseline: 100% category accuracy, 89% mention recall, 0 leaks.

## What broke along the way

- The first evaluation run caught `wsrep_sst_auth=user:password` going through the redactor because the key name did not match the secret-word rule. The rule now covers `*_auth` keys, and the case stays as a regression test.
- Counters named like secrets (`tokens_per_second`, `password_attempts=3`) were being redacted and made logs unreadable; numeric counter keys are now excluded.
- The egress guard first used Python's `is_private`, which also treats documentation and reserved ranges as local. A unit test caught it; the guard now lists the local ranges explicitly.

## Limitations

- **Redaction is best effort.** It can miss a secret with no recognisable shape and no key name, and it deliberately skips short hex strings (they are mostly commit hashes and ids). Read the output of `redact` before sending logs to a model you do not control.
- **Host names are not pseudonymised**, only IP addresses, and only when asked for (or for remote endpoints).
- **The offline baseline is a regression floor, not a benchmark.** It was written while looking at the 14 cases, so its score says nothing about real incidents. Measure a real model on your own incidents with `eval --cases DIR`.
- **A model can still be wrong.** Evidence quotes are verified; the cause and the steps are not. The note is a starting point for a person.
- **No webhook server, no state, no ticket integration.** Pair it with [alert-chatops-bridge](https://github.com/soheiltaherpoor/alert-chatops-bridge) to get notes into chat.

## Design decisions

1. [Redact first, best effort, and guard the endpoint](docs/decisions/0001-redact-first-and-guard-the-endpoint.md)
2. [The model suggests, the tool never acts](docs/decisions/0002-the-model-suggests-the-tool-never-acts.md)
3. [Evaluate with planted secrets, keep an offline baseline as a floor](docs/decisions/0003-evaluate-with-planted-secrets.md)

## License

MIT. See [LICENSE](LICENSE).
