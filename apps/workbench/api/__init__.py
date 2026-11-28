"""Public surface of the ``apps.workbench.api`` package."""

from .protocol import CoreAPI, MacSOCCoreAPI, ModuleDescriptorView

__all__ = ["CoreAPI", "MacSOCCoreAPI", "ModuleDescriptorView"]
