"""Normalization pipeline for MacSOC collectors.

Converts raw collector output into the shared :class:`core.contracts.Observation`
and :class:`core.contracts.Event` models, with UTC timestamps and original
context retained. Owned by agent-01 (Core Platform).
"""
