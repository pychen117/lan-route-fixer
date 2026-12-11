"""Platform services registry.

The engine in this package is platform neutral: it never imports platform
code. Each platform tree ships a package that registers a *services* object
here when it is imported:

* ``linux/usr/lib/lan-route-fixer/lanrf_linux`` -- systemd, polkit, netlink
* ``windows/lanrf_win``                        -- IP Helper API, UAC, tasks

:func:`get` returns the registered services, auto-importing the conventional
package for :data:`sys.platform` when nothing registered itself yet (so a
stray ``import lanrf.config`` still resolves real paths and backends). Without
any platform package the neutral fallback answers "not supported" everywhere
instead of guessing.

The interface is duck typed; :class:`PlatformServices` below is the neutral
default and also documents every hook the engine may call.
"""

import importlib
import sys

# Platform key -> conventional package name (plugin discovery by naming).
_PACKAGE_BY_KEY = {
    "linux": "lanrf_linux",
    "windows": "lanrf_win",
}

# Registered services, keyed by the platform name they advertise. A single
# process activates the one matching ``sys.platform``; other registrations
# (e.g. a test suite importing every platform package on one host) stay
# inert instead of fighting over one global slot.
_REGISTRY = {}
_TRIED = set()
_NEUTRAL = None


class PlatformServices:
    """Neutral fallback: every hook reports "not supported" or does nothing.

    A real platform package subclasses nothing -- it only has to provide the
    methods it overrides -- but keeping this class complete makes the contract
    explicit and keeps engine code free of ``hasattr`` probes.
    """

    name = "neutral"

    # -- backend -----------------------------------------------------------

    def create_backend(self):
        """Return the :class:`lanrf.backends.NetworkBackend` for this platform."""
        from .backends import UnsupportedBackend

        return UnsupportedBackend(self.name)

    # -- paths and console ---------------------------------------------------

    def config_paths(self):
        """Platform path layout as a dict, or ``None`` for the POSIX defaults.

        ``lanrf.config`` resolves CONFIG_PATH/STATE_PATH/... at import time and
        falls back to the XDG/``/etc``/``/run`` layout when this returns None.
        """
        return None

    def setup_stdio(self):
        """Console encoding plumbing before anything prints (no-op on POSIX)."""

    # -- repair ---------------------------------------------------------------

    def fix_targets(self, targets, config=None, prefer_daemon=True, backend=None):
        """Make the routes for *targets* true; returns the outcome dict.

        The outcome shape is the one every caller expects (the CLI, both
        GUIs and the TUI all read the same keys): ``return_code``, ``stderr``,
        ``stdout``, ``items``, ``method`` and a human readable ``method_label``.
        """
        return {
            "return_code": 1,
            "stderr": "该平台没有可用的修复通道（platform services 未注册）",
            "stdout": "",
            "items": [],
            "method": "none",
            "method_label": "无可用通道",
        }

    def describe_failure(self, return_code, stderr=""):
        """Human readable reason for a repair failure."""
        message = f"修复失败（退出码 {return_code}）"
        if stderr:
            return f"{message}：{stderr}"
        return message

    # -- diagnostics -----------------------------------------------------------

    def helper_status(self):
        """Privileged-helper diagnostics for ``doctor``, or ``None``."""
        return None

    def environment_findings(self, backend):
        """Platform specific ``doctor`` findings about the environment."""
        return []

    def background_findings(self, backend):
        """Platform specific ``doctor`` findings about background repair."""
        return []

    def background_hint(self):
        """One line telling the user how to start background repair here."""
        return ""

    # -- discovery ---------------------------------------------------------------

    def discover_targets(self, resolve_names=True):
        """LAN neighbour discovery for ``scan``; empty when unsupported."""
        return []

    # -- daemon -------------------------------------------------------------------

    def open_monitor(self, backend):
        """Kernel route event source for the daemon, or ``None`` to poll."""
        return None

    def run_daemon_glib(self, daemon):
        """Run *daemon* under the platform main loop (D-Bus mode).

        Raises ``RuntimeError`` when the platform has no such mode; the CLI
        catches that and continues without it.
        """
        raise RuntimeError("该平台没有 D-Bus 守护模式")

    # -- watchdog ------------------------------------------------------------------

    def watchdog_state(self):
        """Background-repair status dict for the TUI (daemon/timer/enabled)."""
        return {"daemon": "unknown", "timer": "unknown", "enabled": "unknown"}

    def watchdog_help_lines(self):
        """Overlay lines explaining how to enable background repair here."""
        return []

    # -- misc -------------------------------------------------------------------------

    def admin_hint(self, command):
        """Platform appropriate wording for "this command needs privileges"."""
        return f"需要管理员权限：sudo {command}"


def register(services):
    """Register *services* for its platform (called by platform packages)."""
    _REGISTRY[str(getattr(services, "name", "neutral"))] = services
    return services


def _platform_key():
    """The registry key for this interpreter, or ``None`` off-platform."""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform.startswith("win"):
        return "windows"
    return None


def ensure():
    """Register the conventional platform package for this OS, if present.

    Safe to call any time; repeated calls are cheap (``importlib`` caches,
    failed lookups are memoised). Returns the platform key or ``None``.
    """
    global _NEUTRAL
    key = _platform_key()
    if key is None:
        return None
    if key not in _REGISTRY and key not in _TRIED:
        _TRIED.add(key)
        try:
            importlib.import_module(_PACKAGE_BY_KEY[key])
        except ImportError:
            pass
    if key not in _REGISTRY and _NEUTRAL is None:
        _NEUTRAL = PlatformServices()
    return key


def get():
    """The services for *this* platform, or the neutral fallback.

    A platform package that registered under a different key than the running
    OS never hijacks the engine: e.g. the test suite imports ``lanrf_win`` on
    a Linux host, and engine code there must keep using the Linux services.
    """
    key = ensure()
    services = _REGISTRY.get(key) if key is not None else None
    if services is not None:
        return services
    if _NEUTRAL is None:
        _NEUTRAL = PlatformServices()
    return _NEUTRAL
