"""lanrf_tui -- the full-screen terminal dashboard.

The TUI is platform neutral (pure standard library: no curses, so it also runs
in the Windows terminal) and lives apart from both GUIs:

* ``lanrf_gui`` in ``linux/`` -- the GTK4/libadwaita desktop window
* ``lanrf_gui`` in ``windows/`` -- the tkinter control deck

Platform specifics (how a repair is authorized, which background service runs
the watchdog) come from :mod:`lanrf.platform`, never from here.
"""

from .dashboard import (  # noqa: F401  (re-exported)
    Canvas,
    Tui,
    build_view,
    char_width,
    demo_state,
    fit,
    gather_snapshot,
    probe,
    run,
    text_width,
    truncate,
    wrap,
)

__all__ = [
    "Canvas",
    "Tui",
    "build_view",
    "char_width",
    "demo_state",
    "fit",
    "gather_snapshot",
    "probe",
    "run",
    "text_width",
    "truncate",
    "wrap",
]
