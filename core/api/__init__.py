"""Public surface of the shared CoreAPI adapter package."""

from .protocol import CoreAPI, MacSOCCoreAPI, ModuleDescriptorView

__all__ = ["CoreAPI", "MacSOCCoreAPI", "ModuleDescriptorView"]
