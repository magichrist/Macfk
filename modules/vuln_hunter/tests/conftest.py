"""Make the MacSOC root importable from this agent-owned test directory."""

import sys
from pathlib import Path

REPO_ROOT = (
    Path(__file__).resolve().parents[3]
)  # .../modules/vuln_hunter/tests → repo root
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
