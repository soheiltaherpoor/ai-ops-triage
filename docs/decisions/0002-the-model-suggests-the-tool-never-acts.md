# 2. The model suggests, the tool never acts

Status: accepted

## Context

Log lines can be written by an attacker (a user agent, a username, a failed login) and a model reads them as part of its prompt. A model can also be confidently wrong. An assistant that runs the commands it suggests turns both problems into incidents.

## Decision

The tool has no code path that executes anything the model returns. The input is wrapped as data, and the system prompt says to treat it as untrusted. The reply must be JSON in a fixed shape with a category from a closed list; anything else is rejected once with a reason fed back to the model and then fails with exit code 1. Evidence quotes must exist in the input after whitespace and case normalisation; invented ones are dropped and confidence is lowered. Steps that delete data, restart or stop services, change configuration or permissions, or run downloaded code are marked `needs approval` with the reason. Text in the input that looks like instructions to an AI is reported as a warning.

## Consequences

- A hostile log line can at worst produce a misleading note, not an action. The note still goes to a person.
- Prompt-injection detection is a warning, not a defence: the pattern list will miss phrasings. The defence is that nothing the model says is trusted or run.
- The risky-step patterns are a floor, not a classifier. A harmful step that does not match is shown as diagnostic, so teams that automate on this output must add their own allowlist.
- Integrations are left to the caller: run `triage --format json` and decide what to do with it.
