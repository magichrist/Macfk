"""Evidence manager (First.md §4.6).

Registers collected artifacts, computes SHA-256 integrity hashes, verifies
integrity on demand, tracks collection metadata and source, and records
evidence relationships. Nothing here touches passwords, tokens, cookies, or
auth secrets (First.md §12).
"""

from .evidence_manager import EvidenceManager

__all__ = ["EvidenceManager"]
