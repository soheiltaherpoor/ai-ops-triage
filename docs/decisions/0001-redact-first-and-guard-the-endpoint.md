# 1. Redact first, best effort, and guard the endpoint

Status: accepted

## Context

Logs contain connection strings, tokens and personal data. Sending them to a language model, especially a hosted one, moves that data out of the environment that was protecting it. Perfect detection of secrets is not possible, so a design that depends on it will fail silently.

## Decision

Everything is redacted before it reaches any backend, and the extract is redacted again after it is shortened. The model's answer is redacted too. Model endpoints are checked before use: loopback, link-local, RFC 1918 and IPv6 ULA addresses and single-label host names (a compose service) count as local; anything else is refused unless `--allow-remote` is given, and a remote endpoint must use https. IP addresses are pseudonymised by default for remote endpoints. The `redact` command shows exactly what would be sent. The limits of redaction are written down in `docs/redaction.md` and the README rather than hidden.

## Consequences

- A secret in a recognised shape or next to a secret-looking key name never leaves the process. That is tested, not claimed.
- Unrecognised secrets still can get through. The recommended setup for sensitive logs is a local model, and the tool makes that the easy path.
- The local-network test uses explicit ranges, not Python's `is_private`, which also treats documentation and reserved ranges as private. A test pins this.
- Over-redaction costs some context for the model. Counter-style keys and boring values are excluded to keep that cost low.
