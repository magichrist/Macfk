"""Reporting engine (First.md §4.7).

Report interfaces plus JSON/JSONL/Markdown/HTML/CSV exporters and ZIP
evidence-package support. Reports are reproducible: the same input produces
byte-stable output.
"""

from .engine import Report, ReportEngine

__all__ = ["Report", "ReportEngine"]
