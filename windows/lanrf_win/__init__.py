"""Windows platform package.

Everything in this package is Windows-only: the IP Helper API backend, its
ctypes bindings, the scheduled-task helpers and the UAC-aware repair path. The
neutral engine lives in :mod:`lanrf` (``core/``) and reaches Windows only
through the services object registered here -- the engine itself never imports
this package.

Modules
-------
backend       Windows network backend (single routing table, /32 host routes)
winapi        ctypes binding of the Windows IP Helper API
taskmod       logon scheduled task (LanRouteFixer) install/remove
services      the :mod:`lanrf.platform` adapter for Windows
"""

from lanrf import platform as _platform

from . import services as _services

_platform.register(_services.SERVICES)
