.PHONY: test-ci help

# Workspace tests + build e2e binaries + integration tests (see .github/workflows/ci.yml).
test-ci:
	@bash scripts/test-ci-local.sh

help:
	@echo "Targets:"
	@echo "  test-ci   Run workspace tests and integration tests like CI"