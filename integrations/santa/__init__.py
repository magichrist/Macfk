"""Santa integration (agent-09).

Detects an installed Santa (santactl), verifies its version, and returns
graceful unavailability when Santa is not installed. Optional — MacSOC works
without it (docs/First.md §13).
"""
