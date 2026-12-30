"""Registry for pluggable target adapters."""

from typing import Dict, List, Optional
from sentinelfuzz.adapters.base import TargetAdapter
from sentinelfuzz.adapters.generic_cli import GenericCLIAdapter
from sentinelfuzz.adapters.http_api import HttpApiAdapter
from sentinelfuzz.adapters.native_cli import NativeCLIAdapter
from sentinelfuzz.adapters.python_cli import PythonCLIAdapter
from sentinelfuzz.models import TargetKind


class AdapterRegistry:
    """Central registry of trusted target adapters."""

    def __init__(self) -> None:
        self._adapters: Dict[TargetKind, TargetAdapter] = {}

    def register(self, adapter: TargetAdapter) -> None:
        self._adapters[adapter.kind] = adapter

    def get(self, kind: TargetKind) -> Optional[TargetAdapter]:
        return self._adapters.get(kind)

    def list_all(self) -> List[TargetAdapter]:
        return list(self._adapters.values())


_REGISTRY: Optional[AdapterRegistry] = None


def get_registry() -> AdapterRegistry:
    """Return singleton adapter registry with built-in adapters registered."""
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = AdapterRegistry()
        _REGISTRY.register(PythonCLIAdapter())
        _REGISTRY.register(NativeCLIAdapter())
        _REGISTRY.register(GenericCLIAdapter())
        _REGISTRY.register(HttpApiAdapter())
    return _REGISTRY
