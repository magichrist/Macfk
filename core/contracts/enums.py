"""Shared enums for MacSOC findings and results.

Severity (impact) and confidence (analyst belief) are separate dimensions;
confidence is not a mathematical probability. See docs/First.md §6.1.
"""

from enum import Enum


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ModuleStatus(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    UNSUPPORTED = "UNSUPPORTED"


class IntegrityStatus(str, Enum):
    VERIFIED = "verified"
    MISSING = "missing"
    TAMPERED = "tampered"
    UNVERIFIED = "unverified"
