using Avalonia;
using Avalonia.Animation;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Suhang.Desktop;

/// One tool page inside the dashboard window: one window, a centered frosted pill dock on top, each tool its own
/// spacious workspace. It keeps the members the tools used on their former windows — Title, Content, Activate, Close, Closed —
/// so opening and tearing down a tool works seamlessly; dialogs it owns belong to the dashboard window.
internal sealed class PageHost : ThemeVariantScope
{
    readonly Dashboard shell;
    public string Key { get; }
    public string Title { get; }
    /// Kept (hidden) when another page is shown instead of being closed: the disk scan survives a look at other pages.
    public bool KeepAlive { get; init; }
    /// The window's minimum client size while this page is shown (the tool windows' former minimums plus the switcher).
    public Size MinimumSize { get; init; }
    public event EventHandler? Closed;

    internal PageHost(Dashboard shell, string key, string name) { this.shell = shell; Key = key; Title = "USB Link · " + name; }

    public Control? Content { get => Child; set => Child = value; }
    public Window Owner => shell;
    public IReadOnlyList<Window> OwnedWindows => shell.OwnedWindows;
    public IStorageProvider StorageProvider => shell.StorageProvider;
    public void Activate() => shell.ShowPage(this);
    public void Show(Window _) => shell.ShowPage(this);
    public void Close() => shell.ClosePage(this);
    internal void RaiseClosed() => Closed?.Invoke(this, EventArgs.Empty);

    public static implicit operator Window?(PageHost? page) => page?.shell;
}

public sealed partial class Dashboard
{
    /// The switcher's pages in order: key, label, icon and the window tint token while it is shown.
    static readonly (string Key, string Label, string Icon, string Tint)[] Pages =
    [
        ("home", "總覽", Icons.Pulse, "PageHome"),
        ("share", "共享", Icons.Folder, "PageShare"),
        ("security", "安全", Icons.Shield, "PageSecurity"),
        ("disk", "磁碟", Icons.Drive, "PageDisk"),
        ("files", "檔案", Icons.Link, "PageDisk"),
        ("details", "設定", Icons.Sliders, "PageDetails")
    ];
    readonly Grid pages = new();
    readonly List<PageHost> hosted = new();
    PageHost? current;
    readonly Dictionary<string, (Border Pill, TextBlock Text)> navItems = new();
    readonly Dictionary<string, Control> navIcons = new();
    Border? headerStatusBadge;
    Window? quickJumpWindow;
    Control overviewPage = null!;

    internal PageHost NewPage(string key, string name, double minWidth, double minHeight, bool keepAlive = false) =>
        new(this, key, name) { KeepAlive = keepAlive, MinimumSize = new Size(minWidth, minHeight) };
    static readonly Size OverviewMinimum = new(520, 420);

    void ApplyMinimum(Size size)
    {
        WindowFit.SetMinimum(this, size.Width, size.Height);
    }

    internal void ShowPage(PageHost page)
    {
        if (ReferenceEquals(current, page)) { Activate(); return; }
        Leave();
        if (!hosted.Contains(page)) { hosted.Add(page); pages.Children.Add(page); }
        page.IsVisible = true; overviewPage.IsVisible = false; current = page;
        SelectNav(page.Key); ApplyMinimum(new Size(Math.Max(OverviewMinimum.Width, page.MinimumSize.Width), Math.Max(OverviewMinimum.Height, page.MinimumSize.Height)));
        if (!IsVisible) Show();
        // A new window used to lay itself out on Show; a page must be laid out before callers look into it.
        UpdateLayout();
        SyncTaskManager();
        Activate();
    }

    internal void ShowOverview() { Leave(); overviewPage.IsVisible = true; SelectNav("home"); ApplyMinimum(OverviewMinimum); }

    internal void ClosePage(PageHost page)
    {
        if (!hosted.Remove(page)) return;
        pages.Children.Remove(page); page.IsVisible = false;
        if (ReferenceEquals(current, page)) { current = null; overviewPage.IsVisible = true; SelectNav("home"); ApplyMinimum(OverviewMinimum); }
        page.RaiseClosed();
    }

    /// Closes every tool page (tray hide, program exit): the same teardown the tool windows had.
    void CloseAllPages() { quickJumpWindow?.Close(); foreach (var page in hosted.ToArray()) ClosePage(page); }

    void Leave()
    {
        if (current is not { } page) return;
        current = null;
        if (page.KeepAlive) { page.IsVisible = false; SyncTaskManager(); }
        else ClosePage(page);
    }

    void Navigate(string key)
    {
        switch (key)
        {
            case "share": OpenSMBManager(); break;
            case "security": OpenSecurity(); break;
            case "disk": OpenDiskUsage(); break;
            case "files": OpenFileTools(); break;
            case "details": OpenDetails(); break;
            default: ShowOverview(); break;
        }
    }

    void SelectNav(string key)
    {
        foreach (var (k, (pill, text)) in navItems)
        {
            var on = k == key;
            pill.Res(Border.BackgroundProperty, on ? "CardHover" : "Transparent");
            pill.Res(Border.BorderBrushProperty, on ? "Stroke" : "Transparent");
            text.Res(TextBlock.ForegroundProperty, on ? "Ink" : "Muted");
            text.FontWeight = on ? FontWeight.SemiBold : FontWeight.Medium;
            if (navIcons.TryGetValue(k, out var glyph))
                foreach (var p in glyph.GetVisualDescendants().OfType<Shape>())
                    p.Res(Shape.StrokeProperty, on ? "Accent" : "Muted");
        }
        if (headerStatusBadge != null) headerStatusBadge.IsVisible = key != "home" && ClientSize.Width >= 920;
        ApplySky();
    }

    bool skyHooked;
    /// The window's sky: a soft warm diagonal gradient behind every page so elevated frosted cards pop cleanly.
    void ApplySky()
    {
        if (!skyHooked) { skyHooked = true; ActualThemeVariantChanged += (_, _) => ApplySky(); }
        Color C(string key) => this.TryFindResource(key, ActualThemeVariant, out var v) && v is SolidColorBrush b ? b.Color : Colors.Gray;
        Background = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(C("BgFrom"), 0), new GradientStop(C("BgFrom"), .4), new GradientStop(C("BgTo"), 1) }
        };
    }

    /// Segmented frosted-glass navigation dock with leading icons and Ctrl+1..6 keyboard support.
    Control NavBar()
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 3 };
        for (var idx = 0; idx < Pages.Length; idx++)
        {
            var (key, label, icon, _) = Pages[idx];
            var glyph = Icons.Make(icon, 14, "Muted");
            navIcons[key] = glyph;
            var text = Label(label, Scale.Body, FontWeight.Medium, "Muted");
            text.HorizontalAlignment = HorizontalAlignment.Center;
            text.VerticalAlignment = VerticalAlignment.Center;
            var inner = Row(6, glyph, text);
            inner.HorizontalAlignment = HorizontalAlignment.Center;
            var pill = new Border
            {
                Child = inner, Height = 30, Padding = new Thickness(11, 0),
                CornerRadius = new CornerRadius(15), BorderThickness = new Thickness(1),
                MinWidth = 56, Cursor = new Cursor(StandardCursorType.Hand)
            }.Res(Border.BackgroundProperty, "Transparent").Res(Border.BorderBrushProperty, "Transparent");
            ToolTip.SetTip(pill, $"{label}（Ctrl+{idx + 1}）");
            Avalonia.Automation.AutomationProperties.SetName(pill, label);
            var k = key;
            pill.PointerEntered += (_, _) => { if (navItems[k].Text.FontWeight != FontWeight.SemiBold) pill.Res(Border.BackgroundProperty, "HoverTint"); };
            pill.PointerExited += (_, _) => { if (navItems[k].Text.FontWeight != FontWeight.SemiBold) pill.Res(Border.BackgroundProperty, "Transparent"); };
            pill.PointerPressed += (_, e) => { if (e.GetCurrentPoint(pill).Properties.IsLeftButtonPressed) { Navigate(k); e.Handled = true; } };
            navItems[key] = (pill, text); row.Children.Add(pill);
        }
        SizeChanged += (_, _) =>
        {
            var showIcons = ClientSize.Width >= 700;
            foreach (var g in navIcons.Values) g.IsVisible = showIcons;
            if (headerStatusBadge != null) headerStatusBadge.IsVisible = current != null && ClientSize.Width >= 920;
        };
        return new Border
        {
            Child = row, Padding = new Thickness(3), CornerRadius = new CornerRadius(18), BorderThickness = new Thickness(1),
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
    }

    // ---------- Raycast / PowerToys style Global Quick-Jump Command Palette (Ctrl+K) ----------

    sealed record QuickJumpItem(string Title, string Subtitle, string Category, string Icon, string Tone, string Keywords, Action Run);

    void AttachGlobalShortcuts()
    {
        KeyDown += (_, e) =>
        {
            var ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control) || (OperatingSystem.IsMacOS() && e.KeyModifiers.HasFlag(KeyModifiers.Meta));
            if (!ctrl) return;
            if (e.Key == Key.K) { OpenQuickJump(); e.Handled = true; return; }
            var index = e.Key switch
            {
                Key.D1 => 0, Key.D2 => 1, Key.D3 => 2, Key.D4 => 3, Key.D5 => 4, Key.D6 => 5,
                _ => -1
            };
            if (index >= 0 && index < Pages.Length) { Navigate(Pages[index].Key); e.Handled = true; }
        };
    }

    Control QuickJumpTrigger()
    {
        var kbd = new Border
        {
            CornerRadius = new CornerRadius(5), Padding = new Thickness(5, 1), BorderThickness = new Thickness(1),
            Child = Label("Ctrl+K", Scale.Footnote, FontWeight.SemiBold, "Subtle")
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        var btn = new Button
        {
            Height = 28, Padding = new Thickness(10, 0, 7, 0), CornerRadius = new CornerRadius(14), BorderThickness = new Thickness(1),
            Cursor = new Cursor(StandardCursorType.Hand), VerticalAlignment = VerticalAlignment.Center,
            Content = Row(6, Icons.Make(Icons.Search, 13, "Muted"), Label("快速跳轉", Scale.Callout, FontWeight.Medium, "Muted"), kbd)
        }.Res(Button.BackgroundProperty, "Field").Res(Button.BorderBrushProperty, "Stroke");
        btn.Classes.Add("secondary");
        btn.PointerEntered += (_, _) => btn.Res(Button.BackgroundProperty, "CardHover");
        btn.PointerExited += (_, _) => btn.Res(Button.BackgroundProperty, "Field");
        ToolTip.SetTip(btn, "搜尋並直達任意功能模組（Ctrl+K）");
        Avalonia.Automation.AutomationProperties.SetName(btn, "快速跳轉功能");
        btn.Click += (_, _) => OpenQuickJump();
        return btn;
    }

    void OpenQuickJump()
    {
        if (quickJumpWindow != null) { quickJumpWindow.Activate(); return; }
        QuickJumpItem[] catalog =
        [
            new("連線總覽與流量圖表", "查看 Windows 主機 IP、Mac／iPad 即時速率與快捷開關", "總覽", Icons.Pulse, "TileOrange", "home overview ip speed traffic 總覽 流量 測速", ShowOverview),
            new("SMB 共享資料夾與權限", "新增共享目錄、設定專用帳戶與訪客讀寫權限", "共享", Icons.Folder, "TileTeal", "smb share folder nas 共享 資料夾 權限 訪客", OpenSMBManager),
            new("程式外網規則與簽章審計", "設定經 USB 代理聯網規則、檢視進程流量與數位簽章", "安全", Icons.Apps, "TileBlue", "vpn proxy socks ss process signature 程式 簽章 代理 圈x", () => OpenSecurity(TasksTab)),
            new("USB 直連應用程式授權", "管理獲准透過 USB 專線通訊的本機程式清單", "安全", Icons.Usb, "TilePurple", "gateway usb direct allow 授權 直連", () => OpenSecurity(GatewayTab)),
            new("Windows 防火牆規則", "為指定 EXE 建立出站／入站允許或阻止規則", "安全", Icons.Shield, "TileOrange", "firewall port tcp udp 防火牆 規則 阻止", () => OpenSecurity(FirewallTab)),
            new("OpenSSH 服務與授權公鑰", "啟動 sshd、鎖定僅限 USB Mac 連線、匯入 authorized_keys", "安全", Icons.Terminal, "TileGreen", "ssh openssh pub key ed25519 公鑰 終端", () => OpenSecurity(OpenSSHTab)),
            new("USB 實體裝置與 TCP 連線診斷", "檢視已連接 USB 硬體速率、磁碟區容量與活躍 TCP 連線", "安全", Icons.Globe, "TileTeal", "usb device storage tcp 診斷 隨身碟 速率", () => OpenSecurity(DiagnosticsTab)),
            new("磁碟空間視覺化分析", "以環狀圖、方塊圖、最大檔案或副檔名排行找出空間佔用並批量清理", "磁碟", Icons.Drive, "TileOrange", "disk space sunburst treemap extension clean 磁碟 空間 清理 大檔案 副檔名", OpenDiskUsage),
            new("重複與相似圖片去重", "比對完全相同與視覺相似照片，自動保留最高畫質並一鍵清理副本", "磁碟", Icons.DuplicateImages, "TileGreen", "duplicate similar photo image picture dedup 圖片 照片 去重 相似 重複", OpenDiskUsageDuplicates),
            new("NTFS 資料夾連結（Junction）", "在不同磁碟或路徑映射同一份實體資料夾", "檔案", Icons.Link, "TilePurple", "junction symlink link 資料夾 連結 映射", () => OpenFileTools(0)),
            new("EXE 數位簽章批次檢查", "掃描整個資料夾內所有執行檔的 Authenticode 憑證有效性", "檔案", Icons.Executable, "TileBlue", "exe authenticode cert 簽章 批次 驗證", () => OpenFileTools(1)),
            new("SHA-256 檔案雜湊校驗", "計算檔案或資料夾 SHA-256 並比對官方預期雜湊值、匯出 CSV", "檔案", Icons.Hash, "TileGreen", "sha256 hash checksum csv 雜湊 校驗 完整性", () => OpenFileTools(2)),
            new("偏好設定與網際網路共享", "開機自啟、iPad 照片隔離、外觀主題與 Mac 網路共享", "設定", Icons.Sliders, "TileGray", "settings theme dark light nat internet 設定 主題 深色 淺色 網路共享", OpenDetails),
        ];

        Window? dialog = null;
        var input = new TextBox { Watermark = "輸入關鍵字搜尋功能（例如：SSH、SHA-256、SMB、防火牆、磁碟、代理）…" };
        input.InnerLeftContent = WithMargin(Icons.Make(Icons.Search, 15, "Muted"), new Thickness(8, 0, 0, 0));
        var listPanel = new StackPanel { Spacing = 4 };
        var filtered = catalog.ToList();
        var activeIndex = 0;

        void Execute(QuickJumpItem item)
        {
            dialog?.Close();
            Dispatcher.UIThread.Post(item.Run, DispatcherPriority.Background);
        }

        void RebuildList()
        {
            var q = (input.Text ?? "").Trim();
            filtered = q.Length == 0
                ? catalog.ToList()
                : catalog.Where(x => x.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                                     x.Subtitle.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                                     x.Category.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                                     x.Keywords.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
            activeIndex = filtered.Count == 0 ? -1 : Math.Clamp(activeIndex, 0, filtered.Count - 1);
            listPanel.Children.Clear();
            if (filtered.Count == 0)
            {
                listPanel.Children.Add(EmptyState.Make(Icons.Search, "找不到相符的功能", "試試搜尋「共享」、「SSH」、「簽章」、「磁碟」或「SHA-256」。"));
                return;
            }
            for (var i = 0; i < filtered.Count; i++)
            {
                var idx = i;
                var item = filtered[i];
                var selected = i == activeIndex;
                var catBadge = new Border
                {
                    CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2), VerticalAlignment = VerticalAlignment.Center,
                    Child = Label(item.Category, Scale.Caption, FontWeight.SemiBold, selected ? "Accent" : "Muted")
                }.Res(Border.BackgroundProperty, selected ? "AccentSoft" : "IdleSoft");
                var rowGrid = Columns("Auto,*,Auto,Auto",
                    IconTile.Solid(item.Icon, item.Tone, 32),
                    WithMargin(Column(2, Label(item.Title, Scale.Body, FontWeight.SemiBold), Label(item.Subtitle, Scale.Caption, key: "Muted")), new Thickness(12, 0)),
                    catBadge,
                    WithMargin(Icons.Make(Icons.ArrowRight, 14, selected ? "Accent" : "Subtle"), new Thickness(8, 0, 2, 0)));
                foreach (var c in rowGrid.Children) c.VerticalAlignment = VerticalAlignment.Center;
                var rowBtn = new Border
                {
                    Child = rowGrid, Padding = new Thickness(10, 8), CornerRadius = new CornerRadius(10),
                    BorderThickness = new Thickness(1), Cursor = new Cursor(StandardCursorType.Hand)
                }.Res(Border.BackgroundProperty, selected ? "AccentSoft" : "Transparent")
                 .Res(Border.BorderBrushProperty, selected ? "Accent" : "Transparent");
                rowBtn.PointerEntered += (_, _) => { if (idx != activeIndex) rowBtn.Res(Border.BackgroundProperty, "HoverTint"); };
                rowBtn.PointerExited += (_, _) => { if (idx != activeIndex) rowBtn.Background = Brushes.Transparent; };
                rowBtn.PointerPressed += (_, ev) => { if (ev.GetCurrentPoint(rowBtn).Properties.IsLeftButtonPressed) { Execute(item); ev.Handled = true; } };
                listPanel.Children.Add(rowBtn);
            }
        }

        input.TextChanged += (_, _) => { activeIndex = 0; RebuildList(); };
        input.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Down && filtered.Count > 0) { activeIndex = (activeIndex + 1) % filtered.Count; RebuildList(); e.Handled = true; }
            else if (e.Key == Key.Up && filtered.Count > 0) { activeIndex = (activeIndex - 1 + filtered.Count) % filtered.Count; RebuildList(); e.Handled = true; }
            else if (e.Key == Key.Enter && activeIndex >= 0 && activeIndex < filtered.Count) { Execute(filtered[activeIndex]); e.Handled = true; }
            else if (e.Key == Key.Escape) { dialog?.Close(); e.Handled = true; }
        };

        RebuildList();
        var scroller = new ScrollViewer { Content = listPanel, MaxHeight = 380, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
        var foot = Columns("*,Auto",
            Hint("↑↓ 選擇功能 · Enter 立即前往 · Esc 關閉", "Subtle", Scale.Caption),
            Hint("Ctrl+1 ~ Ctrl+6 切換分頁", "Subtle", Scale.Caption));
        dialog = quickJumpWindow = AppWindow.Dialog("功能快速跳轉", 580, Column(12, input, scroller, Rule(), foot));
        dialog.Opened += (_, _) => input.Focus();
        dialog.Closed += (_, _) => quickJumpWindow = null;
        _ = dialog.ShowDialog(this);
    }
}
