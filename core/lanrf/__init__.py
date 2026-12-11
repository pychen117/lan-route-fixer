"""Platform-neutral, UI-neutral implementation of lan-route-fixer.

This package (``core/``) is the engine: it never imports platform code and
never imports any user interface. The platform pieces live in sibling trees
and plug in through :mod:`lanrf.platform`:

``lanrf_linux`` (linux/)  Linux backend, rtnetlink, D-Bus, PolicyKit, Avahi
``lanrf_win``   (windows/) IP Helper API backend, UAC, scheduled tasks
``lanrf_tui``   (tui/)     the full-screen terminal dashboard
``lanrf_gui``   (linux/)   the GTK4/libadwaita desktop window

Package layout
--------------

``model``       pure data shapes: route entries, destinations, protocol stamps
``targets``     target parsing, validation, normalisation
``config``      config file load/save plus daemon state publication
``platform``    the platform services registry (plugin seam)
``backends``    backend protocol, neutral fallback and selection
``reconcile``   the pure inspect/plan/apply engine
``checks``      read-only status for the CLI and the GUIs
``cleanup``     garbage collection for routes/rules and stale targets
``routing``     interface selection policy
``sshconfig``   OpenSSH client config parser and physical-LAN filter
``system``      multi-config reconciliation for root-owned background paths
``daemon``      the reconcile loop (event source via the platform services)
``doctor``      diagnostics
``cli``         command line interface
``dispatch``    command line / GUI decision for the entry points
"""

__all__ = [
    "backends",
    "checks",
    "cleanup",
    "cli",
    "config",
    "daemon",
    "dispatch",
    "doctor",
    "model",
    "platform",
    "reconcile",
    "routing",
    "sshconfig",
    "system",
    "targets",
]

__version__ = "2.5.0"
