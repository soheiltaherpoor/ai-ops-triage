PYTHON ?= python3

.PHONY: help test demo eval lint

help:
	@echo "test   unit tests and repository invariants"
	@echo "demo   triage the example log and alert with the offline heuristic backend"
	@echo "eval   score the heuristic backend on the evaluation cases (CI gate)"
	@echo "lint   flake8 on the code and tests"

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) -m aiops_triage redact --report < examples/disk-full.log
	$(PYTHON) -m aiops_triage triage examples/disk-full.log
	$(PYTHON) -m aiops_triage triage examples/alertmanager.json --format json

eval:
	$(PYTHON) -m aiops_triage eval --min-category-accuracy 0.9 --min-mention-recall 0.8

lint:
	$(PYTHON) -m flake8 --max-line-length 300 aiops_triage tests
