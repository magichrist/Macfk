"""Detection engine (First.md §4.2).

Loads declarative, versioned YAML detection rules and evaluates normalized
observations/events against them. Rules never contain executable code.
"""

from .engine import DetectionEngine

__all__ = ["DetectionEngine"]
