"""Entry point for the PyInstaller build of lan-route-fixer.

``windows/build-exe.cmd`` freezes this module into
``lan-route-fixer.exe``.  The frozen executable is the same command line as
``linux/usr/bin/lan-route-fixer``: ``status``, ``import-ssh``, ``fix``,
``run``, ``daemon``, ``doctor`` and ``tui`` all work without Python installed.

``--version`` is handled here because the POSIX launcher normally answers it
before dispatch; ``lanrf.cli.cli_main`` installs the console plumbing and then
runs the argparse command line.
"""

import sys


def main(argv):
    if argv and argv[0] in ("--version", "-V"):
        from lanrf import __version__

        print(f"lan-route-fixer {__version__}")
        return 0
    # A static import so PyInstaller bundles the Windows platform package even
    # though lanrf.platform discovers it dynamically by convention.
    import lanrf_win  # noqa: F401

    from lanrf.cli import cli_main

    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
