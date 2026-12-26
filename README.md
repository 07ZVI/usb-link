<div align="center">

<img src="design/icons/usb-link-icon-v2.svg" width="96" height="96" alt="USB Link icon" />

# USB Link

**Connect an Apple Mac or iPad to Windows over a single USB Type-C data cable — no Ethernet cable required.**

[![CI](https://github.com/07ZVI/usb-link/actions/workflows/ci.yml/badge.svg)](https://github.com/07ZVI/usb-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/07ZVI/usb-link?include_prereleases&label=release)](https://github.com/07ZVI/usb-link/releases)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
![Windows x64](https://img.shields.io/badge/host-Windows%20x64-0078D6.svg)

**English** | [简体中文](README.zh-CN.md)

</div>

USB Link turns a direct USB Type-C connection into a usable local network between Windows, macOS, and iPadOS. On top of the link, the Windows desktop cockpit manages native SMB file sharing, per-app USB proxy/VPN rules, OpenSSH, optional Internet sharing, disk analysis, and everyday file utilities.

> [!NOTE]
> **Status:** Preview (source version in [`VERSION`](VERSION)). **Windows / Mac / iPad hardware acceptance is still pending.** Passing builds and automated tests do not guarantee support on every device. See [`docs/VALIDATION.md`](docs/VALIDATION.md) and [`docs/RELEASE-SCOPE.md`](docs/RELEASE-SCOPE.md).

## Highlights

| Module | What it does |
| --- | --- |
| **USB Direct Networking** | Connects supported Macs and iPads to Windows over USB Type-C with automatic interface and IP setup (`10.6.9.1` host). Includes Mac USB NCM zero-copy TX / NTB decode optimizations, iPad NCM startup recovery, and a built-in **browser speed test** (no Mac script needed). |
| **SMB File Sharing** | Manages Windows native SMB shares, persistent volume-GUID bindings (resilient to drive-letter changes and disk reconnects), dedicated accounts, guest access, and diagnostics. Connect natively from Mac **Finder** (`⌘K`) or iPad **Files**. |
| **Security & Per-App Proxy** | Unified 5-tab security center (`程式規則`, `USB 直連`, `Windows 防火牆`, `OpenSSH`, `連線診斷`): live process & Authenticode monitor, per-app USB proxy/VPN routing with WFP guard and dual-stack owner lookup, Windows Firewall rules, and optional Windows → Mac Internet sharing (off by default). |
| **OpenSSH Management** | Install `OpenSSH Server` online via Windows Update or offline from the pinned signed Microsoft MSI, control service startup, and import/inspect/delete `authorized_keys` entries per local Windows account. |
| **Disk Analyzer & Photo Dedup** | SpaceSniffer-style read-only scanner with drive gauges, **Sunburst**, **Treemap**, **List** (folder contents, largest files, extension rankings), `ext:` filters, batch recycle collector, and **Duplicate & Similar Images** detection (SHA-256 + pHash / luma / RGB). |
| **File Tools** | Drag-and-drop utilities for cross-drive NTFS **folder junctions**, batch **EXE digital signature** inspection, and **SHA-256** hashing with live verification and CSV export. |
| **Unified Desktop Cockpit** | 6-page frosted Bento workspace (`總覽`, `共享`, `安全`, `磁碟`, `檔案`, `設定`) with `Ctrl+1..6` navigation, `Ctrl+K` quick jump palette, light/dark themes, and system tray mode. |

## Interface Preview

![USB Link dashboard preview showing Mac and iPad USB connections and SMB sharing](docs/images/dashboard.png)

<sub>Earlier synthetic UI preview (pre-navigation refresh and previous icon); devices, traffic, and speeds are example data, not hardware benchmarks. See [`docs/DESIGN.md`](docs/DESIGN.md) for the current 6-page layout and design system.</sub>

## Getting Started

1. **Connect hardware:** plug your Mac or iPad into the Windows x64 host using a USB Type-C cable that supports data transfer.
2. **Install USB Link:** download the Windows x64 installer (`USB-Link-<version>-windows-x64.exe`) from [Releases](https://github.com/07ZVI/usb-link/releases), verify its hash against `SHA256SUMS`, and follow the setup wizard (accept terms, choose optional components, and install).
3. **Authorize the device:** approve the connected device and wait for its USB IP address to appear on the **Overview (`總覽`)** page.
4. **Share files (optional):** open **Sharing (`共享`)**, add folders, configure accounts/permissions, and connect using the displayed address:
   - **Mac:** Finder → Go → Connect to Server (`⌘K`) → `smb://10.6.9.1`
   - **iPad:** Files → Browse → More (`…`) → Connect to Server → `smb://10.6.9.1`
5. **Measure throughput (optional):** click **瀏覽器測速** on the Mac card and open the shown URL in your Mac browser. Results reflect bidirectional browser TCP throughput including browser overhead.

A direct USB link does **not** automatically share Internet access. Windows → Mac Internet sharing is opt-in and starts disabled.

## Components (Windows x64 Host)

Prepare only the components needed for your devices. USB Link checks and reuses compatible existing installations first.

| Component | Purpose | Reusing existing installs | Official source |
| --- | --- | --- | --- |
| **.NET 10 Runtime (x64)** | Desktop UI (end users do not need the SDK) | Reuses system `Microsoft.NETCore.App 10.x` (x64 only; .NET 8/9 or x86 do not satisfy this) | [Microsoft downloads](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) |
| **Apple Mobile Device Support / Service** | Windows ↔ iPad communication (not needed for Mac-only use) | Checks existing Apple service first; no need to uninstall iTunes | [Apple iTunes for Windows](https://www.apple.com/itunes/) |
| **Apple USB driver** | Windows recognition of iPad | Skipped when the target device already has the required binding | [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/Search.aspx?q=Apple%20Mobile%20Device) |
| **Wintun 0.14.1 (AMD64)** | Virtual network adapter for Mac and iPad shared-host paths | Official signed archive embedded; reuses a verified compatible DLL | [Wintun](https://www.wintun.net/) |
| **Zadig 2.9** | Optional WinUSB binding tool for Mac USB interfaces | Official binary embedded; skipped when interfaces already use WinUSB | [Zadig](https://zadig.akeo.ie/) |
| **Windows OS components** | WinUSB, SMB, WFP, WinNAT, firewall | Provided by Windows; SMB still requires accounts, folders, and permissions | Built into Windows |

See the [component preparation guide](docs/DEPENDENCIES.md) for pinned official downloads, checksums, and offline preparation steps.

## Build from Source

Requires **Go 1.27.3** (see [`go.mod`](go.mod)), **.NET SDK 10.0.100** (`global.json` allows `latestFeature` roll-forward), **Python 3.9+**, and **Git**:

```sh
python3 scripts/project.py setup     # enable repo hooks & fast-forward pulls
python3 scripts/project.py check     # tests, vet, desktop contracts, architecture & source audit
python3 scripts/project.py package   # build & verify release package in out/
```

Outputs in `out/` include an unsigned Windows x64 installer, macOS `x64`/`arm64` helper tools, a committed-source ZIP, and `SHA256SUMS`. Network access is required to restore Go/NuGet dependencies. External drivers, Apple installers, and the .NET runtime are not bundled with source archives.

## Documentation

- **Getting started & packaging:** [Building](docs/BUILDING.md) · [Dependencies (EN)](docs/DEPENDENCIES.md) / [依赖说明 (中文)](docs/DEPENDENCIES.zh-CN.md) · [Installation lifecycle (中文)](docs/INSTALLATION-LIFECYCLE.zh-CN.md) · [Release scope](docs/RELEASE-SCOPE.md)
- **Architecture & design:** [Architecture](docs/ARCHITECTURE.md) · [Design system](docs/DESIGN.md) · [Disk analyzer](docs/DISK-USAGE.md)
- **Networking & security:** [iPad USB path](docs/IPAD-USB-PATH.md) · [Internet sharing](docs/INTERNET-SHARING.md) · [OpenSSH](docs/OPENSSH.md) · [Mac SS USB firewall](docs/MAC-SS-FIREWALL.md) · [Browser speed test](docs/BROWSER-SPEED-TEST.md)
- **Verification & project:** [Validation record](docs/VALIDATION.md) · [Workspace & sync](docs/WORKSPACE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

Original code is licensed under [GPL-3.0-only](LICENSE), with the narrowly scoped [official Wintun DLL linking exception](LICENSE-WINTUN-EXCEPTION). Third-party components retain their own licenses; see [`licenses/THIRD-PARTY.txt`](licenses/THIRD-PARTY.txt).
