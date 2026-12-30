PYTHON ?= python3

.PHONY: test compile lab check

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -v

compile:
	$(PYTHON) -m compileall -q src tests

lab:
	PYTHONPATH=src $(PYTHON) -m wifi_audit_lab lab

check: compile test
