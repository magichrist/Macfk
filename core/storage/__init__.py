"""SQLite storage services for MacSOC (First.md §6).

Schema for ModuleRun, Observation, Event, Finding, Evidence, and IOC with
migrations, foreign keys, transactions per collection session, WAL, indexes,
retention, integrity validation, and export/backup. No secrets are stored.
Owned by agent-01 (Core Platform).
"""
