"""DataGuard — behavioral monitoring for ransomware-like activity and exfiltration.

First.md Module 14. Produces observations and findings; never blocks, kills,
or modifies anything on the host. Findings are hypotheses ("suspicious
behavior"), not proof of compromise.
"""

from .module import DataGuard, create_module

__all__ = ["DataGuard", "create_module"]
