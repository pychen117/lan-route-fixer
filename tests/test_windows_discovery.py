"""Tests for the Windows ARP-table discovery (``lanrf_win.discovery``).

The parser and the target builder are pure, so they run on every platform.
The live ``arp -a`` probe is guarded by ``sys.platform``, stays read-only
(``record=False`` keeps the discovery cache untouched) and never asserts a
non-empty table: a quiet machine legitimately has none.
"""

import ipaddress
import sys
import unittest

try:  # ``python -B tests/test_windows_discovery.py``: tests/ is on sys.path
    import support  # noqa: F401 -- puts the platform trees on sys.path
except ImportError:  # ``python -m unittest tests.test_windows_discovery``
    from tests import support  # noqa: F401

from lanrf_win import discovery

IS_WINDOWS = sys.platform.startswith("win")


class StubBackend:
    """Only ``is_usable`` matters to :func:`lanrf_win.discovery.build_targets`."""

    def __init__(self, usable=()):
        self.usable = set(usable)

    def is_usable(self, interface):
        return interface in self.usable


class ParseArpOutputTests(unittest.TestCase):
    def test_entries_follow_their_interface_header(self):
        output = (
            b"Interface: 192.168.4.31 --- 0xd\r\n"
            b"  Internet Address      Physical Address      Type\r\n"
            b"  192.168.4.1           74-49-d2-fc-22-9c     dynamic\r\n"
            b"  192.168.4.94          00-41-0e-ee-f0-15     static\r\n"
        )
        self.assertEqual(
            discovery.parse_arp_output(output),
            [
                (13, "192.168.4.1", "74:49:d2:fc:22:9c"),
                (13, "192.168.4.94", "00:41:0e:ee:f0:15"),
            ],
        )

    def test_localised_header_bytes_do_not_matter(self):
        # GBK on a zh-CN console: only the ASCII ``--- 0x..`` marker and the
        # entry lines are matched; the localised title and type column are not.
        output = (
            "接口: 192.168.4.31 --- 0xd\r\n"
            "  Internet 地址         物理地址              类型\r\n"
            "  192.168.4.1           74-49-d2-fc-22-9c     动态\r\n"
        ).encode("gbk")
        self.assertEqual(
            discovery.parse_arp_output(output),
            [(13, "192.168.4.1", "74:49:d2:fc:22:9c")],
        )

    def test_title_lines_and_incomplete_entries_are_skipped(self):
        output = (
            b"\r\n"
            b"192.168.4.1 74-49-d2-fc-22-9c\r\n"  # before any interface header
            b"Interface: 10.0.0.1 --- 0x7\r\n"
            b"  10.0.0.99          <incomplete>          invalid\r\n"
            b"  10.0.0.2           74-49-d2-fc-22        dynamic\r\n"  # 5 octets
            b"  10.0.0.3           74-49-d2-fc-22-9c     dynamic\r\n"
        )
        self.assertEqual(
            discovery.parse_arp_output(output),
            [(7, "10.0.0.3", "74:49:d2:fc:22:9c")],
        )


class BuildTargetsTests(unittest.TestCase):
    def test_usable_adapters_only_and_deduplicated(self):
        entries = [
            (13, "192.168.4.1", "74:49:d2:fc:22:9c"),
            (13, "192.168.4.1", "74:49:d2:fc:22:9c"),  # duplicate address
            (13, "192.168.4.94", "00:41:0e:ee:f0:15"),
            (99, "10.10.60.101", "aa:bb:cc:dd:ee:ff"),  # adapter is gone
            (7, "10.8.0.1", "11:22:33:44:55:66"),  # tunnel adapter
        ]
        backend = StubBackend({"WLAN"})
        names = {13: "WLAN", 7: "aTrustVNIC"}
        targets = discovery.build_targets(entries, names, backend)
        self.assertEqual(
            [target["address"] for target in targets],
            ["192.168.4.1", "192.168.4.94"],
        )
        for target in targets:
            self.assertEqual(target["interface"], "WLAN")
            self.assertEqual(target["family"], 4)
            self.assertEqual(target["name"], target["address"])
            self.assertEqual(target["state"], "REACHABLE")
            self.assertRegex(target["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
            ipaddress.IPv4Address(target["address"])


@unittest.skipUnless(IS_WINDOWS, "the ARP table and adapter names need Windows")
class LiveArpTests(unittest.TestCase):
    def test_detect_targets_matches_the_backend_view(self):
        from lanrf_win.backend import WindowsBackend

        backend = WindowsBackend()
        targets = discovery.detect_targets(
            resolve_names=False, backend=backend, record=False
        )
        physical = set(backend.list_interfaces())
        for target in targets:
            self.assertEqual(
                sorted(target),
                ["address", "family", "interface", "mac", "name", "state"],
            )
            self.assertIn(target["interface"], physical)
            self.assertRegex(target["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
            ipaddress.IPv4Address(target["address"])


if __name__ == "__main__":
    unittest.main()