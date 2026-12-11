"""LAN neighbour discovery for Windows (the ARP table via ``arp -a``).

The IP Helper table APIs do not work on the Windows 11 build this port was
developed against: ``GetIpNetTable`` returns success but fills the buffer
with uninitialised rows, and ``GetIpNetTable2`` rejects valid interface
indices with ``ERROR_INVALID_PARAMETER``.  That is the same failure mode the
:mod:`lanrf_win.winapi` docstring records for ``GetUnicastIpAddressTable``,
which is why that module sources addresses from ``GetAdaptersAddresses``
instead -- and why the neighbour table is read from ``arp`` here.

``arp -a`` output is localised (the header lines are Chinese on a zh-CN
system) but the parts that matter are not: entry lines start with an IPv4
address and a hyphen-separated MAC, and each interface block is introduced
by ``--- 0x<ifindex>``.  Parsing runs on the raw bytes, so the console code
page cannot corrupt it.

The result shape matches Linux's :mod:`lanrf_linux.discovery`: target dicts
with ``name``/``address``/``family``/``interface``/``mac``/``state``.  There
is no Avahi equivalent on Windows, so *resolve_names* is accepted but does
nothing and *name* stays the address.
"""

import re
import subprocess

from lanrf.backends import get_backend

# ``  192.168.4.1           74-49-d2-fc-22-9c     动态`` -- the type column is
# localised and deliberately not matched: an entry with a complete MAC is a
# usable neighbour whatever its type says.
_ENTRY = re.compile(rb"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})")
# ``接口: 192.168.4.31 --- 0xd`` / ``Interface: 192.168.4.31 --- 0xd``
_IFACE = re.compile(rb"---\s*0x([0-9A-Fa-f]+)")


def parse_arp_output(output):
    """Parse raw ``arp -a`` bytes into ``(ifindex, address, mac)`` tuples.

    Pure and testable on any host.  Lines before the first interface header
    (the localised table title) are skipped, as are lines that do not start
    with a complete IPv4/MAC pair -- invalid entries without a hardware
    address fall out naturally.
    """
    entries = []
    current = None
    for line in output.splitlines():
        match = _IFACE.search(line)
        if match:
            current = int(match.group(1), 16)
            continue
        match = _ENTRY.match(line)
        if match is None or current is None:
            continue
        mac = match.group(2).decode("ascii").replace("-", ":").lower()
        entries.append((current, match.group(1).decode("ascii"), mac))
    return entries


def build_targets(entries, names_by_index, backend):
    """Turn parsed ARP entries into target dicts; pure, no system calls.

    *names_by_index* maps an ifindex to an adapter name (see
    :func:`lanrf_win.winapi.get_adapters`).  Entries whose adapter is unknown
    or unusable -- tunnel, virtual or down -- are dropped, matching the
    Linux backend's ``is_usable_interface`` filter, and duplicates by address
    are collapsed the same way ``parse_neighbours`` does.
    """
    discovered = []
    seen = set()
    for ifindex, address, mac in entries:
        name = names_by_index.get(ifindex) or ""
        if not name or address in seen or not backend.is_usable(name):
            continue
        seen.add(address)
        discovered.append(
            {
                "name": address,
                "address": address,
                "family": 4,
                "interface": name,
                "mac": mac,
                # The v1 ARP table has no reachability state; an entry that
                # carries a MAC is resolved, which is what NEIGH_VALID_STATES
                # means downstream.
                "state": "REACHABLE",
            }
        )
    return discovered


def detect_targets(resolve_names=True, backend=None, record=True):
    """Discover private IPv4 LAN neighbours from the ARP table.

    The Linux counterpart of :func:`lanrf_linux.discovery.detect_targets`:
    unless *record* is false, the discovered addresses are written to the
    discovery cache so cleanup can tell "I turned this off last week" apart
    from "this device disappeared in March".  *resolve_names* has no effect
    on Windows (no mDNS resolver is wired up here).
    """
    backend = backend or get_backend()
    try:
        result = subprocess.run(
            ["arp", "-a"], capture_output=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - no arp
        return []
    if result.returncode != 0:  # pragma: no cover - arp should not fail
        return []
    entries = parse_arp_output(result.stdout)
    if not entries:
        return []
    from lanrf_win import winapi

    names_by_index = {
        int(adapter["ifindex"]): adapter.get("name") or ""
        for adapter in winapi.get_adapters()
    }
    discovered = build_targets(entries, names_by_index, backend)
    if record and discovered:
        from lanrf.cleanup import update_discovery_cache

        update_discovery_cache([target["address"] for target in discovered])
    return discovered