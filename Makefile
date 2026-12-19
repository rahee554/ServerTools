# Common tasks. Run `make help` for the list.
SHELL := /usr/bin/env bash
SCRIPTS := $(shell find . -name '*.sh' -not -path './archive/*' -not -path './legacy/*' -not -path './reports/*' -not -path './.git/*')
PREFIX ?= /opt/artflow-server-tools
BIN_DIR ?= /usr/local/bin

.PHONY: help check syntax test lint install uninstall
help:  ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

check: syntax test  ## Syntax check and tests (no root needed)

syntax:  ## bash -n on every script
	@for f in $(SCRIPTS); do bash -n "$$f" || { echo "syntax error: $$f"; exit 1; }; done; echo "syntax ok"

test:  ## Smoke tests
	@bash tests/smoke-test.sh | tail -1 | grep -q 'failed=0' || { echo "tests failed"; bash tests/smoke-test.sh; exit 1; }
	@echo "tests ok"

lint:  ## shellcheck (warnings and above)
	@command -v shellcheck >/dev/null || { echo "install shellcheck first"; exit 1; }
	shellcheck -S warning $(SCRIPTS)

install:  ## Install af-tools globally (sudo make install)
	AF_PREFIX=$(PREFIX) AF_BIN_DIR=$(BIN_DIR) ./install.sh

uninstall:  ## Remove global af-tools links (sudo make uninstall)
	AF_BIN_DIR=$(BIN_DIR) ./install.sh --uninstall
