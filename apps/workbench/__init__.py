"""MacSOC Workbench UI (agent-02 — Workbench UI).

A keyboard-driven Textual TUI that presents and coordinates MacSOC security
investigation modules. The workbench does not implement any security collection
logic; it consumes the shared core APIs (module manager, findings, evidence,
reporting, execution, permissions) owned by agent-01.
"""

__all__ = ["app"]
