"""osquery integration (agent-09).

Detects an installed osquery, verifies its version, checks output compatibility,
and returns graceful unavailability when osquery is not installed. Optional —
MacSOC works without it (docs/First.md §13).
"""
