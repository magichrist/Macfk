"""Shared JSON-schema validation support for contract tests (not collected by pytest).

Resolves cross-schema $ref URLs against a local store so validation works
offline (agent-00 owned).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = REPO_ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"

_STORE: dict[str, dict[str, Any]] = {}
for _schema_path in SCHEMAS.glob("*.schema.json"):
    with _schema_path.open() as _fh:
        _schema = json.load(_fh)
    if _schema.get("$id"):
        _STORE[_schema["$id"]] = _schema


def validator_for(schema_name: str) -> jsonschema.Draft202012Validator:
    with (SCHEMAS / schema_name).open() as fh:
        schema = json.load(fh)
    try:
        resolver = jsonschema.RefResolver.from_schema(schema, store=_STORE)  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        resolver = jsonschema.RefResolver("", schema, store=_STORE)
    return jsonschema.Draft202012Validator(schema, resolver=resolver)


def load_json(path: Path) -> Any:
    with path.open() as fh:
        return json.load(fh)
