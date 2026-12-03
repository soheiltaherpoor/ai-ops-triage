# 3. Evaluate with planted secrets, keep an offline baseline as a floor

Status: accepted

## Context

"It redacts secrets" is easy to claim and easy to break by changing one regular expression. Model quality is hard to compare between models and prompts without a fixed set of incidents.

## Decision

`eval/cases` holds 14 incidents with fake secrets planted in them. A run records every prompt sent to the backend and the final output and counts any planted secret found in either; the gate is zero, always. Category accuracy and mention recall (does the answer mention the facts that matter) have thresholds that CI sets at the level the offline baseline reaches. The fake secrets are built from fragments at run time and expanded from `{{name}}` placeholders, so the repository never holds a complete token-shaped string and secret scanners stay quiet. A test breaks the redactor on purpose to prove the leak check can fail, and another checks that every canary appears in at least one case.

## Consequences

- Changing a redaction rule that lets a known shape through fails CI immediately.
- The offline `heuristic` backend exists so CI needs no model and no network. It was written while looking at these cases, so its accuracy is a regression floor and says nothing about real incidents; the README says so.
- To judge a real model, run `eval --backend ollama --model NAME` or point `--cases` at your own incidents. Recorded replies can be replayed with `--backend replay --replay-dir DIR` to compare prompts without calling a model again.
- 14 cases is small. They show that the machinery works, not that the model is good.
