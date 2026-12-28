"""Optional Layer 2 GPU resource, CUDA watchdog, and profiling plugin for Heming."""

from __future__ import annotations

from .plugin import (
    GpuFacilityPlugin,
    GpuHostCliPlugin,
    GpuMgrRoutePlugin,
    GpuResourceBackendPlugin,
    GpuRunCliPlugin,
)

__version__ = "0.1.0"

__all__ = [
    "GpuFacilityPlugin",
    "GpuHostCliPlugin",
    "GpuMgrRoutePlugin",
    "GpuResourceBackendPlugin",
    "GpuRunCliPlugin",
    "__version__",
]
