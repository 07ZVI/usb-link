# Desktop design system

The Windows desktop app combines Apple's macOS Human Interface Guidelines for typography, spacing, and System Settings colored icon tiles with frosted Bento surfaces over a warm diagonal sky gradient (`BgFrom` → `BgTo`). Elevated frosted cards (`Card` fill + `1px` `Stroke` border + `16pt` `CardRadius`), inset sub-cards (`SubCard`), soft tinted status capsules (`StatusPill`), and a global `Ctrl+K` quick-jump command palette unify all 6 feature modules into one cohesive cockpit.

Every value below is a token in `desktop/Controls/Components.cs` (`Scale`) or `desktop/Theme/Palette.cs`; views use the names, never ad-hoc numbers. 1 pt = 1 DIP, so Windows display scaling stays the only scale.

## Pages & Global Navigation

The centered segmented dock (`NavBar`) holds six pages with leading icons and `Ctrl+1..6` shortcuts; pressing `Ctrl+K` (or clicking `快速跳轉` in the top bar) opens a Raycast / PowerToys style fuzzy launcher across all 12 sub-features. When viewing any non-Overview page on wide windows (`≥ 920 pt`), a live peer status pill stays visible in the top bar.

| Page | Content |
| --- | --- |
| 總覽 | Asymmetric 2-column Bento Cockpit (`6.6*,16,5.4*` on width ≥ 880 pt, single column below). Left column: elevated frosted card containing 「Windows 主機地址」 (clickable 40-pt IP chip + live total throughput `MB/s` + Mac/iPad bandwidth ratio bar) above the 60-s dual-series traffic chart (hover crosshair readout + clickable Mac/iPad legend focus). Right column: frosted peer card (Mac, iPad, USB device inventory) above a 3-row Quick Services card (`SMB 快速共享`, `經 USB 代理 聯網`, `OpenSSH (sshd)`). |
| 共享 | Full-width frosted address banner (clickable `smb://10.6.9.1/` badge, Mac Finder `⌘K` and iPad Files how-to chips, master sharing switch + status, copy button), followed by shared folders with dual `SubCard` principal permission editors (`專用帳戶` & `訪客`) and a 340-pt side column for dedicated SMB credentials, guest access, and SMB repair. |
| 安全 | Five-tab frosted-pill security center (`程式規則`, `USB 直連`, `Windows 防火牆`, `OpenSSH`, `連線診斷` with `Alt+1..5` shortcuts). `程式規則` pairs a 2-row frosted proxy/VPN bar (status-tinted connectivity probe banner + right-anchored `進階設定`) with the single-row-toolbar live process & Authenticode monitor (segmented rule/traffic filter pills with live counts, inline `/` search + clear button, tinted signature verdict capsules, publisher & temporary-folder cues, unsaved draft dots, and an icon-led expandable `SubCard` certificate inspector with `開啟位置` & `複製路徑`). `USB 直連`, `Windows 防火牆`, `OpenSSH`, and `連線診斷` each feature summary status banners, real `ProgramIconView` tiles, structured protocol/endpoint chips, above-the-fold `authorized_keys` management, and a `全部顯示 / 只看 USB / 只看 TCP` diagnostics scope switcher. |
| 磁碟 | Disk space analyzer & duplicate photo studio: launchpad with ring-gauge drive cards, recent scans, and quick-scan presets (`圖片資料夾`, `使用者目錄`, `下載資料夾`, `桌面`, `暫存目錄`), plus 4 workspace modes — Sunburst (`環狀`), Treemap (`方塊`), three-scope List (`資料夾內容`, `最大檔案`, `副檔名排行`), and Duplicate & Similar Images (`圖片去重`, dual SHA-256 + 64-bit 2D DCT pHash / 8×8 luma / 4×4 RGB engine with Smart Select, folder lock protection, and Head-to-Head Inspector preview) — backed by `ext:` filter DSL and a unified batch recycle collector (`待清理`). |
| 檔案 | Three-tab file utility suite (`資料夾連結`, `EXE 簽章`, `SHA-256`) supporting drag-and-drop from File Explorer, visual NTFS Junction source-to-link mapping, result filter pills (`全部` / `通過` / `待查看`), live expected SHA-256 verification pill, and CSV export. |
| 設定 | Centered `880 pt` System Settings column: 「一般」 (`開機自動啟動`, `僅保留網路連線`, `外觀主題`, `畫面縮放`), 「連線診斷」 (`共享電腦網路給 Mac`, required component status), and the collapsible raw diagnostic stream (`詳細診斷 / 調試資訊`). |

The overview is at most 1140 pt wide, centered. Only the chart flexes (140–400 pt) so nothing else stretches. When the window is short, the overview steps down through three density levels before scrolling.

## Type (macOS text styles)

| Token | Size | Weight | Use |
| --- | --- | --- | --- |
| `Display` | 40 | Bold | the hero host IP address on the overview |
| `LargeTitle` | 26 | Bold | tool page hero totals, live traffic, disk totals |
| `Title1` | 22 | Bold | tool page headers and the SMB server address |
| `Title2` | 17 | Semibold | device card titles, dialog titles, OpenSSH state |
| `Title3` | 15 | Semibold | card and section headings, brand name |
| `Body` | 13 | Regular / Medium / Semibold | primary row titles, buttons, table cells |
| `Callout` | 12 | Regular | secondary lines, captions under values, compact pills |
| `Subheadline` | 11 | Regular | row descriptions, badges, footnotes in cards |
| `Footnote` | 10 | Regular | chart axis notes and keyboard shortcut hints |

## Spacing (4-pt grid)

`Hair 2 · Tight 4 · Snug 6 · Small 8 · Medium 12 · Regular 16 · Large 20 · XLarge 24 · XXLarge 32`

Dense layouts (small windows) use `Scale.Pad(level, value)`, which scales a value and snaps it back onto the grid.

## Surfaces & Controls

| Surface / Control | Specification |
| --- | --- |
| Frosted Card (`Card`) | `Card` fill (`#EBFFFFFF` light / `#DE26221E` dark), `1px` `Stroke`, `16pt` `CardRadius` |
| Inset Sub-Card (`SubCard`) | `Field` fill, `1px` `Stroke`, `10pt` radius for nested panels and inspectors |
| Push button (`Action`) | 30 tall capsule (`PillRadius = 15`), primary (`PrimaryFill` / `PrimaryInk`) or bordered secondary (`Control` fill + `Stroke` border + `CardHover` hover) |
| Text field & ComboBox | 30 tall rounded field (`ControlRadius = 8`), `Field` fill, `1px` `StrokeStrong` border, `1.5px` `Accent` focus ring |
| Page switcher (`NavBar`) | Centered frosted pill dock (`Field` + `Stroke`), active segment highlighted with `CardHover` pill and `Accent` icon |
| Status pill (`StatusPill`) | Capsule (`CornerRadius(99)`), `<Tone>Soft` background, `6pt` status dot + `Semibold` label |
| Settings row (`SettingRow`) | `28pt` colored `IconTile.Solid` (`TileBlue`, `TileGreen`, `TileOrange`, `TilePurple`, `TileTeal`, `TileGray`), title + description, trailing switch/chevron, separated by `1px` `Rule()` |

## Disk space map

- Category hues form one warm family around the gold accent (`CatApplication` through `CatOther`), pairing high-contrast espresso ink on light slices and white ink on deep slices.
- Sunburst colors branches by top-level folder hue; Treemap and List color by file category or modification age.
