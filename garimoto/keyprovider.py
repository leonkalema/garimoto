"""Pluggable seed-to-key provider.

The built-in security-access worker only tries textbook-weak transforms. A real
OEM algorithm is not weak, so to get past security access on a bench you supply
the key logic yourself. This is where your own module (for example Zero, your
UDS 0x27 work) plugs in.

A provider derives a key from a seed for a given level, or returns None when it
cannot. Configure it in the run config:

    "key_provider": "mypackage.mymodule:provider"
    "key_provider": "/abs/path/to/keys.py:derive"

The target is either a KeyProvider instance, a KeyProvider subclass (it is
instantiated), or a plain callable (level, seed) -> bytes | None.

Loading a provider imports and runs your code. Only point it at code you trust.
"""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
from typing import Callable, Protocol


class KeyProvider(Protocol):
    def derive_key(self, level: int, seed: bytes) -> bytes | None: ...


class _CallableProvider:
    """Wraps a plain function as a KeyProvider."""

    def __init__(self, fn: Callable[[int, bytes], "bytes | None"]) -> None:
        self._fn = fn

    def derive_key(self, level: int, seed: bytes) -> bytes | None:
        return self._fn(level, seed)


def _resolve_attr(module, attr: str) -> KeyProvider:
    obj = getattr(module, attr)
    if isinstance(obj, type):          # a class: instantiate it
        obj = obj()
    if hasattr(obj, "derive_key"):     # already a provider
        return obj  # type: ignore[return-value]
    if callable(obj):                  # a plain function
        return _CallableProvider(obj)
    raise TypeError(f"key provider '{attr}' is neither a provider nor callable")


def load_key_provider(spec: str) -> KeyProvider | None:
    """Load a provider from a 'module:attr' or '/path/file.py:attr' spec."""
    if not spec:
        return None
    if ":" not in spec:
        raise ValueError("key_provider must be 'module:attr' or '/path/file.py:attr'")
    target, attr = spec.rsplit(":", 1)
    if target.endswith(".py") or "/" in target:
        path = Path(target).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"key provider file not found: {path}")
        name = f"_garimoto_keyprovider_{path.stem}"
        module_spec = importlib.util.spec_from_file_location(name, str(path))
        if module_spec is None or module_spec.loader is None:
            raise ImportError(f"cannot load key provider from {path}")
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        return _resolve_attr(module, attr)
    module = importlib.import_module(target)
    return _resolve_attr(module, attr)
