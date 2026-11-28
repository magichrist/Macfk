#!/usr/bin/env bash
# scripts/test.sh — scoped test runner for MacSOC.
#
# Usage: scripts/test.sh <path>
#
# Runs pytest against exactly one explicit path. Refuses to run without a path
# so the whole repository is never tested by default while other agents still
# own incomplete code (see docs/plans/00-subagent-contract.md §5).
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "error: scripts/test.sh requires an explicit test path" >&2
    echo "usage: scripts/test.sh <path>" >&2
    echo "example: scripts/test.sh core/contracts/" >&2
    exit 2
fi

TEST_PATH="$1"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$TEST_PATH" = "." ] || [ "$TEST_PATH" = "./" ]; then
    echo "error: '.' is not allowed; name an explicit directory or file" >&2
    exit 2
fi

cd "$REPO_ROOT"

if [ ! -e "$TEST_PATH" ]; then
    echo "error: test path does not exist: $TEST_PATH" >&2
    exit 1
fi

exec .venv/bin/python -m pytest "$TEST_PATH" -q
