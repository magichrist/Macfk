"""Make the MacSOC root importable from this agent-owned test directory."""

import sys
from pathlib import Path

REPO_ROOT = (
    Path(__file__).resolve().parents[3]
)  # .../core/threat_intel/tests → repo root
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
