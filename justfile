# justfile — Single-command verification gates for cleanroom-architect
# Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
# SPDX-License-Identifier: MIT

set shell := ["bash", "-euo", "pipefail", "-c"]

python := `if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi`
mypy   := `if [ -x .venv/bin/mypy ]; then echo .venv/bin/mypy; else echo mypy; fi`
pytest := `if [ -x .venv/bin/pytest ]; then echo .venv/bin/pytest; else echo pytest; fi`

default: verify

# Run strict static type checking (mypy --strict)
typecheck:
    {{python}} -m compileall -q src tests
    {{mypy}} --strict src tests

# Run full pytest unit and integration suite
test:
    {{pytest}} -v

# Dogfood cleanroom-architect against its own codebase and synchronize docs
self-audit:
    PYTHONPATH=src {{python}} -m cleanroom_architect.cli sync-docs . --offline
    PYTHONPATH=src {{python}} -m cleanroom_architect.cli audit .

# Measure AST + ComplianceRule scan throughput
benchmark:
    PYTHONPATH=src {{python}} -m cleanroom_architect.cli benchmark . --iterations 100

# Execute all deterministic verification gates in strict order
verify: typecheck test self-audit
