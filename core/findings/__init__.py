"""Finding manager (First.md §4.5).

Creates, deduplicates, and manages findings. Severity (impact) and confidence
(analyst belief) are stored as separate dimensions; confidence is not a
probability. Identical (rule_id, object_identifier) detections collapse into a
single finding whose ``last_seen`` is refreshed on every re-detection.
"""

from .finding_manager import FindingManager, SuppressionRule

__all__ = ["FindingManager", "SuppressionRule"]
