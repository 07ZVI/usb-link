<div align="center">

<img src="design/icons/usb-link-icon-v2.svg" width="96" height="96" alt="USB Link 图标" />

# USB Link

**用一根 USB Type-C 数据线，让 Apple Mac、iPad 与 Windows 建立网络连接，无需网线。**

[![CI](https://github.com/07ZVI/usb-link/actions/workflows/ci.yml/badge.svg)](https://github.com/07ZVI/usb-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/07ZVI/usb-link?include_prereleases&label=release)](https://github.com/07ZVI/usb-link/releases)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
![Windows x64](https://img.shields.io/badge/host-Windows%20x64-0078D6.svg)

[English](README.md) | **简体中文**

</div>

USB Link 将 USB Type-C 直连转换为 Windows、Mac 与 iPad 之间可用的局域网。Windows 桌面端统一提供原生 SMB 文件共享管理、按程序 USB 代理/VPN 控制、OpenSSH 服务与公钥管理、可选互联网共享、磁盘空间分析与图片去重，以及常用文件工具。

> [!NOTE]
> **当前状态：** 预览版（源码版本见 [`VERSION`](VERSION)）。**Windows／Mac／iPad 实机验收仍未完成**；构建与自动化测试通过不代表所有设备均可用。详见 [`docs/VALIDATION.md`](docs/VALIDATION.md) 与 [`docs/RELEASE-SCOPE.md`](docs/RELEASE-SCOPE.md)。

## 主要功能

| 模块 | 说明 |
| --- | --- |
| **USB 直连组网** | 通过 USB Type-C 连接支持的 Mac 与 iPad，自动准备接口与 IP 地址（主机端 `10.6.9.1`）。支持 Mac USB NCM 零拷贝发送 / NTB 解码优化、iPad NCM 启动恢复，以及免脚本的**浏览器测速**。 |
| **SMB 共享管理** | 管理 Windows 原生 SMB 共享、固定分区 GUID 路径（降低盘符变动与重连失效）、专用账户与访客权限及共享诊断。Mac 使用 **Finder**（`⌘K`）、iPad 使用 **文件** App 直连。 |
| **安全中心与 USB 代理** | 五标签安全中心（`程式規則`、`USB 直連`、`Windows 防火牆`、`OpenSSH`、`連線診斷`）：实时进程与 Authenticode 签名监控、按程序 USB 代理/VPN（含 WFP 防护与双栈进程归属查询）、防火墙规则与可选 Windows → Mac 互联网共享（默认关闭）。 |
| **OpenSSH 管理** | 支持通过 Windows Update 在线安装或使用固定签名微软 MSI 离线安装 `OpenSSH Server`，管理服务启停与开机启动，并按 Windows 本地账户导入、查看、删除 `authorized_keys` 公钥。 |
| **磁盘分析与图片去重** | 只读磁盘空间分析器（SpaceSniffer 风格）：驱动器概览、**环状图**、**方块图**、**列表**（文件夹内容 / 最大文件 / 扩展名排行）、`ext:` 过滤、批量移入回收站，以及**图片去重**（SHA-256 + 感知哈希 pHash / 亮度 / RGB 相似图识别）。 |
| **文件工具** | 支持资源管理器拖放：跨盘 NTFS **文件夹链接（Junction）**、批量 **EXE 数字签名检查**、文件/文件夹 **SHA-256 校验**与 CSV 导出。 |
| **全新 6 页桌面界面** | 统一的磨砂 Bento 工作台（`總覽`、`共享`、`安全`、`磁碟`、`檔案`、`設定`），支持 `Ctrl+1..6` 切换、`Ctrl+K` 快速跳转、浅色/深色主题与托盘驻留。 |

## 程序界面预览

![USB Link 主界面：Mac 与 iPad 的 USB 连接状态和 SMB 共享入口](docs/images/dashboard.png)

<sub>早期合成界面预览（改版前导航与旧图标）；设备、流量和速率均为示例数据，不代表实机测速结果。当前 6 页布局与设计规范见 [`docs/DESIGN.md`](docs/DESIGN.md)。</sub>

## 快速开始

1. **连接设备**：准备支持数据传输的 USB Type-C 线，将 Mac 或 iPad 连接到 Windows x64 主机。
2. **安装程序**：从 [Releases](https://github.com/07ZVI/usb-link/releases) 下载 Windows x64 安装包（`USB-Link-<version>-windows-x64.exe`），对照 `SHA256SUMS` 校验后按向导同意条款、选择组件并安装。
3. **授权连接**：按提示授权设备，等待 **总览（`總覽`）** 页面显示已连接及其 USB IP 地址。
4. **共享文件（可选）**：在 **共享（`共享`）** 页面添加文件夹并设置账户与权限，再在设备端连接：
   - **Mac**：Finder → 前往 → 连接服务器（`⌘K`）→ `smb://10.6.9.1`
   - **iPad**：文件 → 浏览 → 更多（`…`）→ 连接服务器 → `smb://10.6.9.1`
5. **浏览器测速（可选）**：在 Mac 卡片点击 **瀏覽器測速**，用 Mac 浏览器打开显示的地址并开始测试。无需安装 Mac 脚本；结果为包含浏览器开销的双向 TCP 吞吐。

USB 直连不会自动共享互联网；Windows → Mac 上网共享为独立可选功能，默认关闭。

## 使用前需要准备的组件（Windows x64 端）

按实际使用的设备准备即可。USB Link 会先检测并复用兼容的已有组件，无需全部重装。

| 组件 | 用途与适用情况 | 已安装时如何处理 | 官方下载 |
| --- | --- | --- | --- |
| **.NET 10 Runtime（x64）** | 显示桌面界面（普通用户不需要 SDK） | 复用系统 `Microsoft.NETCore.App 10.x`（x64）；仅有 .NET 8/9 或 x86 不满足检测 | [Microsoft 下载页](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) |
| **Apple Mobile Device Support / Service** | Windows 与 iPad 通信（只连 Mac 时不需要） | 优先复用现有 Apple 通信服务，不必先卸载 iTunes | [Apple iTunes Windows](https://www.apple.com/itunes/) |
| **Apple USB 驱动** | Windows 识别与连接 iPad | 目标设备已绑定所需驱动时跳过安装 | [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/Search.aspx?q=Apple%20Mobile%20Device) |
| **Wintun 0.14.1（AMD64）** | Mac 连接及 iPad 共享主机路径使用的虚拟网卡 | 已内置官方签名包；复用校验通过的兼容 DLL | [Wintun 官网](https://www.wintun.net/) |
| **Zadig 2.9** | Mac USB 接口需要绑定 WinUSB 时使用 | 已内置官方工具；接口已绑定 WinUSB 时跳过 | [Zadig 官网](https://zadig.akeo.ie/) |
| **Windows 系统组件** | WinUSB、SMB、WFP、WinNAT、防火墙 | 由 Windows 提供；SMB 需配置账户、目录与权限 | 随 Windows 提供 |

固定版本的官方下载直链、校验值与离线准备步骤见[组件准备指南](docs/DEPENDENCIES.zh-CN.md)。

## 从源码构建

需要 **Go 1.27.3**（见 [`go.mod`](go.mod)）、**.NET SDK 10.0.100**（`global.json` 配置 `latestFeature`）、**Python 3.9+** 和 **Git**：

```sh
python3 scripts/project.py setup     # 启用仓库检查钩子与 fast-forward 拉取
python3 scripts/project.py check     # 测试、vet、桌面契约、架构与源码审计
python3 scripts/project.py package   # 构建并校验 out/ 下的发布产物
```

`out/` 输出包括未签名的 Windows x64 安装包、macOS `x64`/`arm64` 辅助工具、源码包与 `SHA256SUMS`。构建时需联网还原 Go/NuGet 依赖；外部驱动、Apple 安装包和 .NET 运行时不随源码包附带。

## 文档索引

- **上手与打包**：[构建说明](docs/BUILDING.md) · [依赖说明 (中文)](docs/DEPENDENCIES.zh-CN.md) / [Dependencies (EN)](docs/DEPENDENCIES.md) · [安装规范](docs/INSTALLATION-LIFECYCLE.zh-CN.md) · [发布范围](docs/RELEASE-SCOPE.md)
- **架构与设计**：[架构](docs/ARCHITECTURE.md) · [设计规范](docs/DESIGN.md) · [磁盘空间分析](docs/DISK-USAGE.md)
- **网络与安全**：[iPad USB 网络路径](docs/IPAD-USB-PATH.md) · [网络共享](docs/INTERNET-SHARING.md) · [OpenSSH 管理](docs/OPENSSH.md) · [Mac SS USB 防火墙](docs/MAC-SS-FIREWALL.md) · [浏览器测速](docs/BROWSER-SPEED-TEST.md)
- **验证与协作**：[验证记录](docs/VALIDATION.md) · [工作区与同步](docs/WORKSPACE.md) · [参与贡献](CONTRIBUTING.md) · [安全说明](SECURITY.md)

## 许可证

原创代码采用 [GPL-3.0-only](LICENSE)，附带范围有限的[官方 Wintun DLL 链接例外](LICENSE-WINTUN-EXCEPTION)。第三方代码保留各自的许可证，详见 [`licenses/THIRD-PARTY.txt`](licenses/THIRD-PARTY.txt)。
