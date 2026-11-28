#!/usr/bin/env bash
# scripts/dev_setup.sh — bootstrap the MacSOC development environment.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -d .venv ]; then
    python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"

echo "dev setup complete: run 'scripts/test.sh <path>' to run scoped tests"
