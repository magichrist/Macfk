"""VulnHunter detection rules loaded from declarative YAML.

Rules are versioned, contain no executable code, and are validated against
``schemas/detection_rule.schema.json`` by the detection engine on load.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE / "detections"


def load_rules() -> list[dict[str, Any]]:
    """Load every VulnHunter detection rule YAML file."""
    rules: list[dict[str, Any]] = []
    if not RULES_DIR.is_dir():
        return rules
    for path in sorted(RULES_DIR.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            rules.append(data)
    return rules


VULN_DETECTION_RULES: list[dict[str, Any]] = load_rules()
