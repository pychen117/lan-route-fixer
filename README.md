# lan-route-fixer

公司 VPN（aTrust / EasyConnect 这类零信任客户端）连上后，会把局域网网段拆成
碎片路由塞进自己的隧道，导致你的 SSH 主机、NAS、打印机时好时坏。这个工具把
你指定的局域网设备「钉」在物理网卡上：VPN 怎么改路由表，这些设备都直连。

## 安装

### Ubuntu / Debian：从源码构建

需要 `debhelper`（`sudo apt install devscripts debhelper build-essential`）：

```sh
dpkg-buildpackage -us -uc -b
sudo apt install ../lan-route-fixer_*_all.deb
```

装好后就有三样东西：

- 终端里输入 `lan-route-fixer`（不带参数）→ 打开控制台面板
- 应用菜单打开「局域网路由修复」→ GTK 界面
- 后台守护进程自动启动 → VPN 抢路由后约 0.3 秒内修好

### Windows

- **最省事**：双击 `windows\fix-lan.cmd`，自动请求管理员权限、写入路由、显示状态。
- **现成的 exe**：[Releases](https://github.com/pychen117/lan-route-fixer/releases) 里的
  `lan-route-fixer.exe`（命令行）和 `lan-route-fixer-gui.exe`（界面），不用装 Python。
- **自己构建**：双击 `windows\build-exe.cmd` 或 `build-gui.cmd`（需要 Python 3.10+）。

Windows 的细节见 [windows/README.md](windows/README.md)。

## 使用教程

### 三步上手（Linux）

```sh
# 1. 终端里直接输入，打开全屏面板（↑↓ 选择，f 修复，s 刷新，? 帮助）
lan-route-fixer

# 2. 或者用命令行添加设备（地址换成你自己的）
lan-route-fixer add 192.168.4.19  --name u55c
lan-route-fixer add 192.168.4.234 --name eda_T2

# 3. 立即修复（会弹一次授权；之后守护进程自动维持）
lan-route-fixer fix
```

两个提醒：

- **公司内网地址不要加**（比如 `10.10.60.101`）——那些本来就该走 VPN。
- 设备太多懒得逐个加？让一台设备代表整个网段：
  `lan-route-fixer add 192.168.4.19 --name "家里局域网" --expand`，
  整个 `192.168.4.0/24` 都会受保护。

### 常用命令

| 命令 | 用途 |
| --- | --- |
| `lan-route-fixer` | 打开终端面板（TUI） |
| `scan` | 扫描局域网里的设备 |
| `check` | 检查所有目标当前是否正常 |
| `fix` | 修复路由 |
| `status` | 查看每个目标现在走哪块网卡 |
| `doctor` | 诊断「设备为什么还是连不上」，直接点名抢路由的那条 |
| `import-ssh` | 从 `~/.ssh/config` 批量导入局域网主机 |
| `prune` | 清理残留路由和很久不见的目标（默认只预演，加 `--yes` 才删） |
| `add` / `remove` / `enable` / `disable` / `set-interface` | 管理目标 |
| `config show` / `get` / `set` | 读写配置 |

每个命令都可以 `--json` 输出（支持的工具都有），方便脚本使用。

### 后台服务

安装后默认有三层保障，可以同时存在（修复是幂等的）：

| 服务 | 作用 |
| --- | --- |
| `lan-route-fixer-daemon.service` | 盯着内核路由事件，一变就修（约 0.3 秒） |
| `lan-route-fixer.timer` | 60 秒兜底轮询 |
| NetworkManager dispatcher | 网卡 / VPN 状态变化时触发一次修复 |

只想用事件驱动的守护进程：

```sh
sudo systemctl disable --now lan-route-fixer.timer
```

## 配置

配置文件是普通 JSON，两处，用户配置优先：

- 用户：`~/.config/lan-route-fixer/config.json`
- 系统（所有用户生效）：`/etc/lan-route-fixer/config.json`

```json
{
  "targets": [
    { "name": "u55c", "address": "192.168.4.19", "interface": "", "enabled": true },
    { "name": "家里局域网", "address": "192.168.4.234", "interface": "", "enabled": true, "expand": true }
  ],
  "routing_mode": "rule",
  "rule_table": 168,
  "interval_seconds": 10,
  "auto_fix": true,
  "expand_host_targets": false,
  "prune_after_days": 30
}
```

常用设置（`lan-route-fixer config set 键 值`）：

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| `routing_mode` | `rule` | `rule` = 独立路由表 + 高优先级规则，VPN 改主表也抢不走；`main` = 只写主表（兼容模式） |
| `rule_table` | `168` | 独立路由表编号（1..252） |
| `interval_seconds` | `10` | 守护进程兜底轮询周期 |
| `auto_fix` | `true` | `false` 时守护进程只检查、不修改 |
| `expand_host_targets` | `false` | 把所有单机目标扩成所在子网 |
| `prune_after_days` | `30` | 停用多久没出现的设备才建议清理 |

`interface` 留空表示自动选择：优先挑与目标同网段的物理网卡。

Windows 的配置在 `%APPDATA%\lan-route-fixer\config.json`，`routing_mode` 保持
`main`（Windows 只有一张路由表，工具自动用 `/32` 主机路由）。

## 工作原理（一段话）

Linux 上，工具把目标路由装进一张独立路由表（`proto 66` 标记，方便识别和回收），
再加一条高优先级的 `ip rule` 指向它。内核查路由时先命中这条规则，所以 VPN
重写主表也影响不到这些目标；目标删除后规则会被自动回收，只回收本工具自己的
东西，绝不动 Tailscale 或 VPN 的路由。Windows 只有一张路由表、没有 `ip rule`，
所以改用更长前缀：给每台主机装一条 `/32` 路由，比 VPN 的 `/25`、`/26` 都精确，
永远优先命中。

## 开发

```sh
python3 -m unittest discover -s tests -t .   # 单元测试（不需要 root）
bash tools/verify-namespace                  # 真实内核端到端验证（不需要 root）
python3 tools/gui-smoke                      # GTK 界面冒烟测试
```

目录结构：

```
core/       平台中立的引擎：路由协调、配置、检查、清理、CLI、doctor
tui/        终端面板（两个平台共用，纯标准库）
linux/      Ubuntu 专属：系统后端、systemd/D-Bus/pkexec、GTK 界面、打包源文件
windows/    Windows 专属：IP Helper 后端、tkinter 界面、exe 构建、PowerShell 工具
debian/     Debian 打包规则
tests/      单元测试
tools/      验证与截图工具
docs/       界面截图
```

引擎（`core/`）不认识任何平台，也不认识任何界面：平台代码通过
`core/lanrf/platform.py` 里的服务注册接入，GUI 和 TUI 各自独立成包。
