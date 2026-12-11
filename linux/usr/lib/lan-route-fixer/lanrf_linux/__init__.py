"""Linux (Ubuntu/Debian) platform package.

Everything in this package is Linux-only: the ``ip``/sysfs backend, the
rtnetlink event source, the D-Bus control interface, the PolicyKit (pkexec)
boundary and the Avahi neighbour discovery. The neutral engine lives in
:mod:`lanrf` (``core/``) and reaches Linux only through the services object
registered here -- the engine itself never imports this package.

Modules
-------
backend       Linux network backend (``ip``, sysfs, policy routing)
netlink       rtnetlink event subscription
dbus          D-Bus control interface (service + client)
daemon_glib   GLib main-loop / D-Bus daemon mode
privileged    client side of the PolicyKit boundary (pkexec)
helper        inside of the trust boundary: validation + kernel mutations
discovery     LAN neighbour discovery (``ip neigh`` + Avahi)
services      the :mod:`lanrf.platform` adapter for Linux
"""

from lanrf import platform as _platform

from . import services as _services

_platform.register(_services.SERVICES)
