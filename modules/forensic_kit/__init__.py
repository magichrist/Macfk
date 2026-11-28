"""ForensicKit — live-response triage and forensic evidence collection.

First.md Module 15. Read-only by default: copies artifacts into an evidence
store, hashes them with SHA-256, and never modifies originals.
"""

from .module import ForensicKit, create_module

__all__ = ["ForensicKit", "create_module"]
