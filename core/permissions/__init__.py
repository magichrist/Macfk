"""Permission context services for MacSOC modules.

Implements the Level 0-3 privilege model (First.md §11): records runtime
permission availability, reports missing *required* permissions, and generates
collection gaps when a resource cannot be fully inspected. Never silently
elevates privileges.
"""
