"""lanrf_gui -- the GTK4/libadwaita desktop window (Linux only).

The GUI lives apart from the terminal dashboard (``lanrf_tui`` in ``tui/``):
the desktop launcher opens this window, a bare ``lan-route-fixer`` in a
terminal opens the dashboard, and both share the neutral engine in ``lanrf``.
"""

from .app import main  # noqa: F401  (re-exported)

__all__ = ["main"]
