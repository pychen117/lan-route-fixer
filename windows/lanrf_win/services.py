"""The :mod:`lanrf.platform` adapter for Windows.

This module is the only place where the neutral engine meets the Windows
system services: the IP Helper API backend, the ``%APPDATA%`` path layout,
UAC/elevation, the console code page and the logon scheduled task. Every
method imports its dependency lazily so that importing ``lanrf_win`` never
drags in the engine modules at registration time (``lanrf.config`` resolves
its paths through this object while it is still being imported itself).

Windows keeps a single routing table: there is no policy-rule hook, no kernel
event source (yet) and no D-Bus daemon mode, so those hooks keep the neutral
defaults.
"""

import json
import os
import sys
from pathlib import Path

TASK_NAME = "LanRouteFixer"


def windows_paths(appdata=None, localappdata=None, programdata=None):
    """Return the Windows path layout as plain ``Path`` objects.

    Deliberately pure (no registry, no environment probing unless an argument
    is omitted) so the Windows branch can be tested on any host.  Windows has
    no ``/etc`` or ``/run``: the machine-wide config lives under
    ``%PROGRAMDATA%`` and the state file under ``%LOCALAPPDATA%``, which is
    already per-user writable.  The fallback state path therefore points at the
    same file (kept because ``read_state`` still consults two locations).
    """
    appdata = Path(
        appdata or os.environ.get("APPDATA") or (Path.home() / "AppData/Roaming")
    )
    localappdata = Path(
        localappdata
        or os.environ.get("LOCALAPPDATA")
        or (Path.home() / "AppData/Local")
    )
    programdata = Path(
        programdata or os.environ.get("PROGRAMDATA") or "C:/ProgramData"
    )
    config_home = appdata / "lan-route-fixer"
    state_path = localappdata / "lan-route-fixer/state.json"
    return {
        "config_home": config_home,
        "config_path": config_home / "config.json",
        "autostart_path": config_home / "autostart/lan-route-fixer.desktop",
        "system_config_path": programdata / "lan-route-fixer/config.json",
        "discovery_cache_path": config_home / "discovered.json",
        "state_path": state_path,
        "fallback_state_path": state_path,
    }


class WindowsServices:
    """Windows implementation of the platform services contract."""

    name = "windows"

    # -- backend -----------------------------------------------------------

    def create_backend(self):
        from .backend import WindowsBackend

        return WindowsBackend()

    # -- paths and console ---------------------------------------------------

    def config_paths(self):
        return windows_paths()

    def setup_stdio(self):
        """Make the Windows console print the UTF-8 diagnostics.

        The console code page defaults to the active ANSI code page (936 on a
        Chinese system), so Python encodes stdout as GBK and the ``✓``/``✗``
        severity symbols raise ``UnicodeEncodeError``. Switch the console to
        UTF-8 and the Python streams to UTF-8 with replacement.
        """
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:  # noqa: BLE001 - no console, or a frozen build
            pass
        for stream_name in ("stdout", "stderr"):
            stream = getattr(sys, stream_name, None)
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is None:
                continue
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):  # pragma: no cover - closed stream
                pass

    # -- repair ---------------------------------------------------------------

    def fix_targets(self, targets, config=None, prefer_daemon=True, backend=None):
        """Repair in the current process; *prefer_daemon* has no meaning here.

        Windows has no pkexec/PolicyKit helper: a route change either succeeds
        from an elevated process (Administrator PowerShell) or fails with
        access denied. The reconciler is therefore run in-process and its
        outcome is wrapped in the same result dict the Linux helper returns,
        so callers keep one shape.
        """
        from lanrf import reconcile
        from lanrf.backends import get_backend
        from lanrf.config import load_config
        from lanrf.reconcile import build_route_items

        backend = backend or get_backend()
        if config is None:
            config = load_config()
        items = build_route_items(targets, backend=backend, config=config)
        if not getattr(backend, "is_privileged", False):
            return {
                "return_code": 65,
                "stderr": (
                    "writing the Windows routing table requires an elevated "
                    "(Administrator) process; open PowerShell as Administrator"
                ),
                "stdout": "",
                "items": items,
                "method": "windows-direct",
                "method_label": "管理员权限",
            }
        outcome = reconcile.reconcile(targets, config, backend)
        errors = outcome.get("errors") or []
        return {
            "return_code": 0 if outcome.get("ok") else 65,
            "stderr": "; ".join(str(error) for error in errors),
            "stdout": json.dumps(outcome, ensure_ascii=False, default=str),
            "items": items,
            "method": "windows-direct",
            "method_label": "管理员权限",
        }

    def describe_failure(self, return_code, stderr=""):
        message = {
            65: "修复失败（权限不足或内核拒绝）",
        }.get(return_code, f"修复失败（退出码 {return_code}）")
        if stderr:
            return f"{message}：{stderr}"
        return message

    # -- discovery ---------------------------------------------------------------

    def discover_targets(self, resolve_names=True):
        """LAN neighbours from the ARP table; *resolve_names* is a no-op here.

        Windows has no Avahi/mDNS resolver wired up, so discovered targets
        keep the address as their name.  :mod:`.discovery` explains why the
        table is read from ``arp -a`` instead of the IP Helper APIs.
        """
        from .discovery import detect_targets

        return detect_targets(resolve_names=resolve_names)

    # -- diagnostics -----------------------------------------------------------

    def helper_status(self):
        # No PolicyKit helper on Windows; doctor skips the section.
        return None

    def environment_findings(self, backend):
        # doctor already reports "kernel route events: unavailable -> polling"
        # from the backend capability flags; here only the Windows specifics.
        findings = [
            {
                "severity": "info",
                "title": "路由事件源：轮询",
                "detail": "Windows 没有 rtnetlink；NotifyRouteChange2 事件源尚未实现",
                "hint": "登录计划任务或常驻守护进程把修复窗口压到一个轮询周期",
            }
        ]
        privileged = bool(getattr(backend, "is_privileged", False))
        findings.append(
            {
                "severity": "ok" if privileged else "warn",
                "title": "管理员权限：" + ("已提权" if privileged else "未提权"),
                "detail": "当前进程可以写路由表"
                if privileged
                else "只读：Windows 没有 pkexec，写路由表必须由 UAC 提权的进程完成",
                "hint": ""
                if privileged
                else "以「管理员身份」打开 PowerShell 后运行 fix，或执行 "
                "windows\\pin-lan.ps1 -Action install 注册登录计划任务",
            }
        )
        provider = getattr(backend, "tunnel_interfaces", None)
        tunnels = provider() if callable(provider) else []
        names = []
        for item in tunnels or []:
            name = item.get("name") if isinstance(item, dict) else str(item)
            if name:
                names.append(name)
        vpn = [
            name
            for name in names
            if any(token in name.lower() for token in ("atrust", "sangfor", "easyconnect"))
        ]
        if vpn:
            findings.append(
                {
                    "severity": "info",
                    "title": "检测到 aTrust/Sangfor 隧道网卡",
                    "detail": ", ".join(vpn),
                    "hint": "aTrust 连接时用 NetMgmt + metric 0 的碎片路由抢占内网；"
                    "本工具用 /32 主机路由（最长前缀优先）把它盖回去",
                }
            )
        if names:
            findings.append(
                {
                    "severity": "info",
                    "title": "检测到隧道/虚拟网卡",
                    "detail": ", ".join(names),
                    "hint": "这些网卡是 VPN 抢路由的来源，本工具不会把目标钉在它们上面",
                }
            )
        return findings

    def background_findings(self, backend):
        from . import taskmod

        findings = []
        if taskmod.task_exists():
            findings.append(
                {
                    "severity": "ok",
                    "title": f"登录计划任务 {TASK_NAME} 已注册",
                    "detail": "登录后自动运行 run，周期性把被抢走的主机路由补回去",
                    "hint": "",
                }
            )
        else:
            findings.append(
                {
                    "severity": "warn",
                    "title": "没有登录计划任务",
                    "detail": f"{TASK_NAME} 未注册（或查询需要权限）",
                    "hint": "管理员 PowerShell 中执行 "
                    "windows\\pin-lan.ps1 -Action install；"
                    "或前台运行 lan-route-fixer run --interval 10",
                }
            )
        return findings

    def background_hint(self):
        return (
            "以管理员身份运行 `lan-route-fixer run --interval 10`，"
            "或执行 windows\\pin-lan.ps1 -Action install 注册登录计划任务，"
            "否则路由只能靠手动 fix"
        )

    # -- watchdog ------------------------------------------------------------------

    def watchdog_state(self):
        from . import taskmod

        try:
            registered = taskmod.task_exists()
        except Exception:  # noqa: BLE001 - schtasks may need elevation
            registered = False
        return {
            "daemon": "已注册" if registered else "未注册",
            "timer": "—",
            "enabled": "—",
        }

    def watchdog_help_lines(self):
        return [
            "",
            "要让修复在 aTrust 重连后自动补回 /32 路由：",
            "",
            "  windows\\pin-lan.ps1 -Action install",
            "",
            "它注册登录计划任务 LanRouteFixer，登录后以管理员身份",
            "周期性运行 run，把被抢走的主机路由补回去。",
        ]

    # -- misc -------------------------------------------------------------------------

    def admin_hint(self, command):
        return f"需要管理员权限：请以管理员身份打开 PowerShell 后运行 {command}"


SERVICES = WindowsServices()
