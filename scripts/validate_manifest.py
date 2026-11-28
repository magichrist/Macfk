#!/usr/bin/env python3
"""Validate a MacSOC module manifest against the frozen schema.

Usage: python scripts/validate_manifest.py <manifest.yaml|.json>

Exit codes: 0 = valid, 1 = invalid, 2 = usage error.

This is agent-00's integration gate tool for reviewing module manifests
against `schemas/module_manifest.schema.json` before they merge.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "module_manifest.schema.json"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(
            "usage: python scripts/validate_manifest.py <manifest.yaml|.json>",
            file=sys.stderr,
        )
        return 2

    path = Path(argv[0])
    if not path.exists():
        print(f"error: manifest not found: {path}", file=sys.stderr)
        return 1

    with SCHEMA_PATH.open(encoding="utf-8") as fh:
        schema = json.load(fh)

    try:
        if path.suffix.lower() in (".yaml", ".yml"):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        print(f"error: cannot parse {path}: {exc}", file=sys.stderr)
        return 1

    if not isinstance(data, dict):
        print(f"invalid: {path}: manifest must be a mapping", file=sys.stderr)
        return 1

    try:
        jsonschema.validate(data, schema)
    except jsonschema.ValidationError as exc:
        print(f"invalid: {path}: {exc.message}", file=sys.stderr)
        return 1

    print(f"valid: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
