"""Event bus (First.md §4, §5.2).

Typed event publishing/subscription for observations, findings, and lifecycle
events, with bounded queues so backpressure can never grow unbounded.
"""

from .bus import BusEvent, EventBus

__all__ = ["BusEvent", "EventBus"]
