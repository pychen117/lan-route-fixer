"""GLib main-loop daemon mode (the D-Bus service) -- Linux only.

The neutral engine (``lanrf.daemon.ReconcileDaemon``) runs a blocking
select()-style loop. Under systemd the daemon instead runs inside a GLib main
loop so it can also answer D-Bus calls. Both paths funnel into the same
``pass_once()``, so the routing behaviour is identical; only the event source
and the loop differ. This module holds everything GLib-specific; the daemon
object itself stays platform neutral.
"""

import signal
import time
import warnings

from lanrf.daemon import DEBOUNCE_SECONDS, REASON_EVENT, REASON_POLL, REASON_START


def _add_glib_signal(daemon, glib, number):
    """Register a GLib signal source, tolerating API drift."""
    candidates = []
    try:  # GLib >= 2.74 moved this into GLibUnix
        from gi.repository import GLibUnix

        candidates.append(GLibUnix.signal_add)
    except (ImportError, AttributeError):  # pragma: no cover
        pass
    if hasattr(glib, "unix_signal_add"):
        candidates.append(glib.unix_signal_add)
    for candidate in candidates:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                candidate(glib.PRIORITY_DEFAULT, number, daemon.request_stop)
            return True
        except Exception:  # noqa: BLE001 - fall back to signal.signal
            continue
    return False


def install_signal_handlers(daemon, glib):
    """Trap SIGTERM/SIGINT/SIGHUP the GLib way, falling back to signal.signal.

    Under GLib the handler must be registered the GLib way, otherwise the
    Python-level handler is deferred until the loop happens to wake up and
    ``systemctl stop`` looks like a hang.
    """
    for signal_name in ("SIGTERM", "SIGINT", "SIGHUP"):
        number = getattr(signal, signal_name, None)
        if number is None:
            continue
        if _add_glib_signal(daemon, glib, number):
            continue
        try:
            signal.signal(number, daemon.request_stop)
        except (ValueError, OSError):  # pragma: no cover - non-main thread
            pass


def bind_glib(daemon, glib, gio, service=None):
    """Attach *daemon* to a GLib main loop.

    ``service`` is the :class:`lanrf_linux.dbus.DaemonService` used to publish
    state changes; it may be ``None`` when only the event loop is wanted.
    """
    daemon._glib = glib
    daemon._gio = gio
    daemon._service = service
    daemon._debouncing = False
    daemon._deadline = time.monotonic() + daemon.poll_interval
    install_signal_handlers(daemon, glib)
    if daemon._monitor is None:
        daemon._monitor = daemon._open_monitor()
    if daemon._monitor is not None:
        glib.io_add_watch(
            daemon._monitor.fileno,
            glib.IOCondition.IN,
            lambda fd, condition: _on_monitor_ready(daemon, fd, condition),
        )
        daemon.logger("watching rtnetlink for route and link changes")
    else:
        daemon.logger(
            "kernel route notifications are unavailable; "
            f"falling back to polling every {daemon.poll_interval:g}s",
            "warning",
        )
    glib.timeout_add_seconds(1, lambda: _on_tick(daemon))
    return daemon


def _on_monitor_ready(daemon, _fd, _condition):
    if daemon._stop:
        return False
    try:
        events = daemon._monitor.wait(timeout=0)
    except (InterruptedError, OSError):  # pragma: no cover
        return False
    if not events:
        return True
    daemon._pending_reason = daemon._classify_events(events)
    # Debounce with a short one-shot timer instead of blocking the loop:
    # a VPN client installs hundreds of routes in a burst and we want to
    # act once, at the end of it.
    if not daemon._debouncing:
        daemon._debouncing = True
        daemon._glib.timeout_add(
            int(DEBOUNCE_SECONDS * 1000), lambda: _finish_debounce(daemon)
        )
    return True


def _finish_debounce(daemon):
    daemon._debouncing = False
    if daemon._stop:
        return False
    reason = getattr(daemon, "_pending_reason", REASON_EVENT)
    daemon._pending_reason = None
    run_pass(daemon, reason)
    daemon._deadline = time.monotonic() + daemon.poll_interval
    return False


def _on_tick(daemon):
    if daemon._stop:
        daemon._glib.timeout_add_seconds(1, lambda: _on_tick(daemon))
        return False
    if time.monotonic() >= daemon._deadline and not daemon._debouncing:
        run_pass(daemon, REASON_POLL)
        daemon._deadline = time.monotonic() + daemon.poll_interval
    return True


def run_pass(daemon, reason=REASON_POLL):
    """One pass plus signal/state publication; used by the GLib loop."""
    try:
        return daemon.pass_once(reason=reason)
    finally:
        if daemon._service is not None:
            daemon._service.publish()


def run_glib(daemon):
    """Run *daemon* under a GLib main loop (systemd/D-Bus mode)."""
    from . import dbus as dbus_module

    if not dbus_module.AVAILABLE:  # pragma: no cover
        raise RuntimeError("python3-gi is required for the D-Bus daemon")
    if not getattr(daemon.backend, "is_privileged", True):
        # Publishing a control interface that cannot repair anything would
        # be worse than not publishing one: the GUI would call it, not get
        # its routes fixed, and fall back to a password prompt anyway.
        # Worse, owning the name would block the real root daemon from
        # answering later.
        daemon.logger(
            "not running as root: watching only, without the D-Bus control "
            "interface (start lan-route-fixer-daemon.service instead)",
            "warning",
        )
        return daemon.run()
    glib, gio = dbus_module.GLib, dbus_module.Gio
    daemon._loop = glib.MainLoop()
    service = dbus_module.DaemonService(daemon)
    bind_glib(daemon, glib, gio, service=service)
    service._loop = daemon._loop
    service.start()
    run_pass(daemon, REASON_START)
    dbus_module.systemd_notify("READY=1\nSTATUS=watching the routing table")
    try:
        daemon._loop.run()
    finally:
        service.stop()
        daemon.stop()
    return 0
