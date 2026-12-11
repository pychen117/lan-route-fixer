"""The :mod:`lanrf.platform` adapter for Linux.

This module is the only place where the neutral engine meets the Linux system
services: systemd units, PolicyKit, rtnetlink and Avahi. Every method imports
its Linux dependency lazily so that importing ``lanrf_linux`` (and therefore
registering the platform) never drags in the heavier modules -- and so the
import-time path resolution in :mod:`lanrf.config` cannot cycle.

Finding dicts use the same shape as :mod:`lanrf.doctor`:
``{"severity", "title", "detail", "hint"}`` with severities
``ok``/``warn``/``fail``/``info``.
"""

import shutil
import subprocess


def _finding(severity, title, detail="", hint=""):
    return {"severity": severity, "title": title, "detail": detail, "hint": hint}


def _systemctl(*args, timeout=5):
    """Ask systemd something, returning '' when it is not available."""
    if not shutil.which("systemctl"):
        return ""
    try:
        result = subprocess.run(
            ["systemctl", *args],
            capture_output=True,
            check=False,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip()


class LinuxServices:
    """Linux implementation of the platform services contract."""

    name = "linux"

    # -- backend -----------------------------------------------------------

    def create_backend(self):
        from .backend import LinuxBackend

        return LinuxBackend()

    # -- paths and console ---------------------------------------------------

    def config_paths(self):
        # None -> the POSIX defaults (XDG / /etc / /run) in lanrf.config.
        return None

    def setup_stdio(self):
        # POSIX terminals are UTF-8 by default; nothing to do.
        return None

    # -- repair ---------------------------------------------------------------

    def fix_targets(self, targets, config=None, prefer_daemon=True, backend=None):
        from . import privileged

        outcome = privileged.fix_targets(
            targets, backend=backend, config=config, prefer_daemon=prefer_daemon
        )
        outcome = dict(outcome)
        method = outcome.get("method")
        outcome["method_label"] = {
            "daemon": "后台守护进程（无需授权）",
            "pkexec": "特权 helper",
            "none": "无需修复",
        }.get(method, "特权 helper")
        return outcome

    def describe_failure(self, return_code, stderr=""):
        from . import privileged

        return privileged.describe_failure(return_code, stderr)

    # -- diagnostics -----------------------------------------------------------

    def helper_status(self):
        from . import privileged

        return privileged.helper_status()

    def environment_findings(self, backend):
        from . import privileged

        # The generic "kernel route events" and "policy routing" lines come
        # from doctor itself (backend capability flags); here only the
        # Linux-system specifics: rtnetlink latency and the helper boundary.
        findings = [
            _finding(
                "info",
                "rtnetlink 事件订阅",
                "RTM_NEWROUTE/RTM_DELROUTE；实测把修复延迟从最长 30s 降到约 0.33s",
            )
        ]
        status = privileged.helper_status()
        if status["helper_exists"]:
            findings.append(
                _finding("ok", "特权 helper 已安装", status["helper_path"])
            )
        else:
            findings.append(
                _finding(
                    "fail",
                    "缺少特权 helper",
                    status["helper_path"],
                    "重新安装 lan-route-fixer 软件包",
                )
            )
        findings.append(
            _finding(
                "ok" if status["pkexec_exists"] else "warn",
                "pkexec：" + ("已安装" if status["pkexec_exists"] else "缺失"),
                status["pkexec_path"],
            )
        )
        return findings

    def background_findings(self, backend):
        findings = []
        timer_active = _systemctl("is-active", "lan-route-fixer.timer")
        daemon_active = _systemctl("is-active", "lan-route-fixer-daemon.service")
        if timer_active:
            findings.append(
                _finding(
                    "info" if daemon_active == "active" else "ok",
                    f"systemd timer：{timer_active}",
                    "作为兜底仍然有效",
                )
            )
        if daemon_active:
            findings.append(
                _finding(
                    "ok" if daemon_active == "active" else "warn",
                    f"事件驱动守护进程：{daemon_active}",
                    "路由变化后约 0.33 秒内修复（实测）"
                    if daemon_active == "active"
                    else "建议启动它",
                )
            )
        elif shutil.which("systemctl"):
            findings.append(
                _finding(
                    "warn",
                    "事件驱动守护进程未激活",
                    "systemctl is-active lan-route-fixer-daemon.service = "
                    + str(daemon_active),
                    "VPN 连接瞬间到下一次轮询之间存在断网窗口；"
                    "启用守护进程可把窗口从最长 30s 降到约 0.33s",
                )
            )
        return findings

    def background_hint(self):
        return (
            "启用 `systemctl enable --now lan-route-fixer-daemon.service`，"
            "否则路由只能靠用户手动修复或 60 秒级的 timer"
        )

    # -- discovery ---------------------------------------------------------------

    def discover_targets(self, resolve_names=True):
        from .discovery import detect_targets

        return detect_targets(resolve_names=resolve_names)

    # -- daemon -------------------------------------------------------------------

    def open_monitor(self, backend):
        from . import netlink

        if not netlink.available():
            return None
        return netlink.RouteMonitor()

    def run_daemon_glib(self, daemon):
        from . import daemon_glib

        return daemon_glib.run_glib(daemon)

    # -- watchdog ------------------------------------------------------------------

    def watchdog_state(self):
        daemon = _systemctl("is-active", "lan-route-fixer-daemon.service", timeout=2)
        timer = _systemctl("is-active", "lan-route-fixer.timer", timeout=2)
        enabled = _systemctl("is-enabled", "lan-route-fixer-daemon.service", timeout=2)
        return {
            "daemon": daemon or "inactive",
            "timer": timer or "inactive",
            "enabled": enabled or "unknown",
        }

    def watchdog_help_lines(self):
        return [
            "",
            "要让修复在 aTrust 重连后自动补回路由：",
            "",
            "  sudo systemctl enable --now lan-route-fixer-daemon.service",
            "",
            "守护进程直接持有 rtnetlink，无需反复授权；",
            "查看日志：journalctl -u lan-route-fixer-daemon -f",
        ]

    # -- misc -------------------------------------------------------------------------

    def admin_hint(self, command):
        return f"需要管理员权限：sudo {command}"


SERVICES = LinuxServices()
