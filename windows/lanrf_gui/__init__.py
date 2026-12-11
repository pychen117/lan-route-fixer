"""lanrf_gui -- the Windows tkinter control deck.

The GUI lives apart from the terminal dashboard (``lanrf_tui`` in ``tui/``,
which also runs in the Windows terminal): double-clicking the GUI exe (or
``lanrf_gui`` with no arguments) opens this window, and the same binary still
runs the CLI when given subcommands.
"""

from .gui import probe_gui, run_gui  # noqa: F401  (re-exported)

# The shared POSIX-style launcher calls ``lanrf_gui.main()``; on Windows that
# is the tkinter deck.
main = run_gui

__all__ = ["main", "probe_gui", "run_gui"]
