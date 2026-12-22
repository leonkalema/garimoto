"""Workers. Import side effects register each one.

Import this package to populate the registry, then call registry() to list them.
"""

from __future__ import annotations

from .base import Worker, WorkerContext, register, registry, get_worker

# Importing these modules registers their workers.
from . import ecu_discovery  # noqa: F401
from . import discovery  # noqa: F401
from . import session    # noqa: F401
from . import secaccess  # noqa: F401
from . import auth        # noqa: F401
from . import did        # noqa: F401
from . import manipulate  # noqa: F401
from . import memory      # noqa: F401
from . import firmware    # noqa: F401
from . import transfer    # noqa: F401
from . import secureboot  # noqa: F401
from . import routine     # noqa: F401
from . import fuzz        # noqa: F401
from . import pqc         # noqa: F401

__all__ = ["Worker", "WorkerContext", "register", "registry", "get_worker"]
