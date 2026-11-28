#!/usr/bin/env bash
# scripts/lint.sh — lint the shell scripts owned by this agent only.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if command -v shellcheck >/dev/null 2>&1; then
    shellcheck scripts/*.sh
else
    echo "shellcheck not found; falling back to bash syntax check" >&2
    for f in scripts/*.sh; do
        bash -n "$f"
    done
    echo "bash syntax OK"
fi
