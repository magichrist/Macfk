"""Baseline engine (First.md §4.4).

Establishes normal system state, compares current state against historical
snapshots, tracks baseline versions. Baselines are scoped to OS build,
hardware, user, and configuration — a single machine's baseline is never
assumed universal.
"""
