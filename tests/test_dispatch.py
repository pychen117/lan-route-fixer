"""Tests for the CLI/GUI dispatch decision.

Regression: ``--config PATH check`` used to open the GUI, because the option's
*value* was tested as if it were a command name.
"""

import importlib.machinery
import importlib.util
import os
import sys
import unittest
from pathlib import Path

try:  # ``python -B tests/test_dispatch.py``: tests/ is on sys.path
    from support import REPO_ROOT  # noqa: F401 - inserts the package directories
except ImportError:  # ``python -m unittest tests.test_dispatch``
    from tests.support import REPO_ROOT  # noqa: F401

from lanrf import dispatch


class DispatchTests(unittest.TestCase):
    def test_commands_are_recognised(self):
        for command in sorted(dispatch.CLI_COMMANDS):
            with self.subTest(command=command):
                self.assertTrue(dispatch.wants_cli([command]))

    def test_option_value_is_not_treated_as_a_command(self):
        # The regression that made `--config x.json check` silently open the GUI.
        self.assertTrue(dispatch.wants_cli(["--config", "/tmp/x.json", "check"]))
        self.assertTrue(dispatch.wants_cli(["--config", "/tmp/x.json", "daemon", "--once"]))
        self.assertTrue(dispatch.wants_cli(["--config", "check", "check"]))
        self.assertTrue(dispatch.wants_cli(["--interval", "5", "daemon"]))

    def test_unknown_option_value_without_command_is_false(self):
        self.assertFalse(dispatch.wants_cli(["--config", "/tmp/x.json"]))
        self.assertFalse(dispatch.wants_cli(["--config", "check"]))

    def test_desktop_launch_is_the_gui(self):
        self.assertFalse(dispatch.wants_cli([]))
        self.assertFalse(dispatch.wants_cli(None))

    def test_unknown_command_falls_through_to_the_gui(self):
        # The real parser rejects it; opening the GUI for a typo is the old
        # behaviour and is deliberately not treated as a CLI invocation.
        self.assertFalse(dispatch.wants_cli(["scna"]))

    def test_help_flags_mean_cli(self):
        for flag in ("-h", "--help", "--version"):
            with self.subTest(flag=flag):
                self.assertTrue(dispatch.wants_cli([flag]))
                self.assertTrue(dispatch.wants_cli(["--config", "/tmp/x", flag]))

    def test_unknown_flag_does_not_claim_to_be_the_cli(self):
        self.assertFalse(dispatch.wants_cli(["--frobnicate"]))

    def test_flags_after_the_command_still_work(self):
        self.assertTrue(dispatch.wants_cli(["daemon", "--interval", "5", "--dbus"]))
        self.assertTrue(dispatch.wants_cli(["check", "--json"]))


class LauncherBootstrapTests(unittest.TestCase):
    """The source-checkout launcher must find the split package trees.

    Regression: the launcher resolved the repository root one directory too
    shallow, so a source checkout silently fell back to an installed
    ``/usr/lib/lan-route-fixer`` -- and ``lanrf_tui`` was not importable from
    there. The engine, the shared TUI and the platform package must all be
    reachable from what the launcher puts on ``sys.path``.
    """

    LAUNCHER = REPO_ROOT / "linux" / "usr" / "bin" / "lan-route-fixer"

    def _load_launcher(self):
        loader = importlib.machinery.SourceFileLoader(
            "lanrf_launcher", str(self.LAUNCHER)
        )
        spec = importlib.util.spec_from_loader("lanrf_launcher", loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)  # runs the sys.path setup, not main()
        return module

    def test_lib_dirs_resolve_the_source_trees(self):
        dirs = self._load_launcher()._lib_dirs()
        self.assertTrue(dirs, "no package directories resolved")
        for directory in dirs:
            self.assertTrue(directory.is_dir(), f"missing: {directory}")
        self.assertTrue(
            any((d / "lanrf" / "__init__.py").is_file() for d in dirs),
            "the neutral engine (core/lanrf) was not resolved",
        )
        self.assertTrue(
            any((d / "lanrf_tui").is_dir() for d in dirs),
            "the shared TUI (tui/lanrf_tui) was not resolved",
        )
        # The launcher resolves *this* platform's tree only, so the two
        # differently-implemented platform packages never collide.
        platform_package = (
            "lanrf_win" if sys.platform.startswith("win") else "lanrf_linux"
        )
        self.assertTrue(
            any((d / platform_package).is_dir() for d in dirs),
            f"the {platform_package} platform package was not resolved",
        )

    def test_lib_dirs_honour_the_env_override(self):
        module = self._load_launcher()
        saved = os.environ.get("LAN_ROUTE_FIXER_LIB")
        parts = ["/tmp/lanrf-a", "/tmp/lanrf-b"]
        # os.pathsep, not a hard-coded ":" -- the separator is ";" on Windows.
        os.environ["LAN_ROUTE_FIXER_LIB"] = os.pathsep.join(parts)
        try:
            self.assertEqual(
                [str(d) for d in module._lib_dirs()], [str(Path(p)) for p in parts]
            )
        finally:
            if saved is None:
                os.environ.pop("LAN_ROUTE_FIXER_LIB", None)
            else:
                os.environ["LAN_ROUTE_FIXER_LIB"] = saved


if __name__ == "__main__":
    unittest.main()
