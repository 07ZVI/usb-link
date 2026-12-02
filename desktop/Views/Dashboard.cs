using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Path = Avalonia.Controls.Shapes.Path;

namespace Suhang.Desktop;

public sealed partial class Dashboard : Window
{
    enum Tone { Idle, Busy, Ok, Warn, Error }

    string WindowsHostIp = "10.6.9.1", ShareUrl = SMBServerAddress;

    readonly TextBlock addressValue = Label("10.6.9.1", Scale.Hero, FontWeight.SemiBold), shareUrlValue = Label(SMBServerAddress, Scale.Body);
    readonly TextBlock versionText = Label(Program.Preview ? "預覽" : "正在核對版本", Scale.Caption, FontWeight.Medium, "Muted");
    readonly StatusPill chip = new("等候裝置");
    TextBlock chipText => chip.Label;
    readonly Border headerDot = new() { Width = 7, Height = 7, CornerRadius = new CornerRadius(3.5), VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock headerPeerCount = Label("待命", Scale.Caption, FontWeight.Medium, "Muted");
    readonly TextBlock notice = Label("", Scale.Secondary), shareStatus = Label("請先連接 USB 裝置", Scale.Secondary, key: "Muted");
    readonly Border noticeBar = new() { CornerRadius = new CornerRadius(Scale.ControlRadius), Padding = new Thickness(Scale.Medium, Scale.Snug), BorderThickness = new Thickness(1), IsVisible = false };
    DeviceStatusView macStatus = null!, ipadStatus = null!;
    readonly ToggleSwitch shareToggle = Switch(), startup = Switch(), networkOnly = Switch();
    readonly TextBlock networkOnlyStatus = Label("", Scale.Caption, key: "Subtle");
    string startupPendingID = "", networkOnlyPendingID = "";
    bool startupRequested, networkOnlyRequested, networkOnlyEnabled = true;
    readonly StackPanel detailRows = new() { Spacing = 0 };
    readonly Grid root = new();
    readonly Grid body = new();
    readonly ScrollViewer bodyScroll = new() { HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
    Control connectionCard = null!, settingsCard = null!, footerControl = null!;
    bool? compactLayout;
    PageHost? detailWindow;
    string detailText = "";
    bool shareEnabled, shareReady, nativeSMB;
    string nativeAccount = "", shareProblem = "";
    readonly bool preview = Program.Preview;
    bool backendEnded;
    readonly TextBlock automaticIsolationStatus = Label("", Scale.Secondary, key: "Muted"), programExitStatus = Label("", Scale.Secondary, key: "Warn");
    string programExitID = "", programExitPhase = "idle";
    bool programExitAwaiting, programExitCommitSent;
    DispatcherTimer? programExitConfirmationTimer;
    long programExitConfirmationGeneration;

    bool KeepInTray => !preview && !Program.NoBackendReader && OperatingSystem.IsWindows();

    readonly TextBlock totalThroughputValue = Label("0.00", Scale.Title1, FontWeight.Bold),
        totalThroughputState = Label("MB/s · 等待傳輸", Scale.Caption, key: "Subtle"),
        ratioMacText = Label("Mac 0%", Scale.Caption, key: "Subtle"),
        ratioIpadText = Label("iPad 0%", Scale.Caption, key: "Subtle"),
        chartReadout = Label("MB/s · 上下行合計", Scale.Callout, key: "Subtle"),
        smbQuickStatus = Label("請先連接 USB 裝置", Scale.Secondary, key: "Muted"),
        smbQuickUrl = Label(SMBServerAddress, Scale.Secondary, FontWeight.Medium, "Accent");
    readonly Border ratioMacBar = new() { Height = 6, CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Stretch },
        ratioIpadBar = new() { Height = 6, CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Stretch };
    readonly Grid ratioTrack = new() { ColumnDefinitions = new ColumnDefinitions("0*,2,100*"), Height = 6 };
    readonly ToggleSwitch smbQuickToggle = Switch();
    Border leftBento = null!, peersBento = null!, servicesBento = null!;
    Grid leftColumn = null!, rightColumn = null!;

    // ---------- backend bridge ----------

    void Send(string action)
    {
        if (backendUnavailable && action != "stop") return;
        if (preview) { SetNotice("介面預覽，不會執行系統操作。"); return; }
        DesktopClient.SendRaw(JsonSerializer.Serialize(new { action }));
    }
    void Copy(string value, string what) => Copy(value, what, showValue: true);
    async void Copy(string value, string what, bool showValue)
    {
        if (Clipboard is { } c) await c.SetTextAsync(value);
        SetNotice("已複製" + what + (showValue ? "：" + value : ""));
    }
    void SetNotice(string text)
    {
        notice.Text = text;
        noticeBar.IsVisible = text != "";
    }

    public Dashboard()
    {
        Title = "USB Link"; Width = 1080; Height = 720; MinWidth = 520; MinHeight = 420;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        WindowFit.Attach(this, 520, 420, customChrome: UsesCustomTitleBar, placeOnOpen: false);
        ConfigureWindowChrome();
        AttachGlobalShortcuts();
        PropertyChanged += (_, e) => { if (e.Property == WindowStateProperty || e.Property == IsVisibleProperty) SyncTaskManager(); };
        FontFamily = new FontFamily(Palette.FontStack);
        this.Res(BackgroundProperty, "PageHome");

        noticeBar.Res(Border.BackgroundProperty, "AccentSoft").Res(Border.BorderBrushProperty, "Stroke");
        Avalonia.Automation.AutomationProperties.SetName(shareToggle, "檔案共享");
        Avalonia.Automation.AutomationProperties.SetName(smbQuickToggle, "SMB 快速共享");
        Avalonia.Automation.AutomationProperties.SetName(startup, "登入 Windows 後自動啟動");
        Avalonia.Automation.AutomationProperties.SetName(networkOnly, "僅保留網路連線");
        Avalonia.Automation.AutomationProperties.SetName(networkOnlyStatus, "僅保留網路連線狀態");
        networkOnlyStatus.TextWrapping = TextWrapping.Wrap; networkOnlyStatus.TextTrimming = TextTrimming.None; networkOnlyStatus.IsVisible = false;
        noticeBar.Child = Row(8, Icons.Make(Icons.Info, 15, "Accent"), notice);

        root.RowDefinitions = new RowDefinitions("Auto,12,*");
        root.Margin = new Thickness(Scale.Margin, UsesCustomTitleBar ? 8 : Scale.Margin, Scale.Margin, Scale.Margin);
        AddAt(root, Column(Scale.Small, Header(), Rule()), 0);
        connectionCard = ConnectionCard(); settingsCard = SettingsCard();
        hero = HeroCard();
        leftColumn = LeftBentoColumn();
        rightColumn = RightBentoColumn();
        body.Children.Add(leftColumn);
        body.Children.Add(rightColumn);
        backendFailure.Res(TextBlock.ForegroundProperty, "Warn");
        backendFailureBanner = new Border
        {
            CornerRadius = new CornerRadius(Scale.ControlRadius + 2), BorderThickness = new Thickness(1),
            Padding = new Thickness(Scale.Inset, Scale.Medium),
            Child = Columns("Auto,12,*", Icons.Make(Icons.Warning, Scale.IconControl, "Warn"), Gap(), backendFailure),
            IsVisible = false
        }.Res(Border.BackgroundProperty, "WarnSoft").Res(Border.BorderBrushProperty, "Stroke");
        bodyScroll.Content = bodyHost = Column(Scale.Gutter, backendFailureBanner, body);
        bodyHost.MaxWidth = BodyMaxWidth; bodyHost.HorizontalAlignment = HorizontalAlignment.Stretch; bodyHost.VerticalAlignment = VerticalAlignment.Center;
        bodyScroll.PropertyChanged += (_, e) => { if (e.Property == ScrollViewer.ViewportProperty) ScheduleFit(); };
        backendFailureBanner.PropertyChanged += (_, e) => { if (e.Property == IsVisibleProperty) ScheduleFit(); };
        footerControl = Footer();
        overview = Rows("*,12,Auto", bodyScroll, Gap(), footerControl);
        overviewPage = overview;
        pages.Children.Add(overview);
        AddAt(root, pages, 2);
        SelectNav("home");

        UpdateResponsiveLayout();
        Content = root;
        SizeChanged += (_, _) => UpdateResponsiveLayout();

        shareToggle.Click += (_, _) => {
            var next = !shareEnabled;
            Send(next ? "share-on" : "share-off");
            if (!preview) {
                shareToggle.IsChecked = smbQuickToggle.IsChecked = next;
                shareStatus.Text = smbQuickStatus.Text = next ? "正在開啟共享…" : "正在關閉共享…";
                shareStatus.Res(TextBlock.ForegroundProperty, "Busy");
                smbQuickStatus.Res(TextBlock.ForegroundProperty, "Busy");
            } else {
                shareToggle.IsChecked = shareEnabled;
            }
        };
        smbQuickToggle.Click += (_, _) => {
            var next = !shareEnabled;
            Send(next ? "share-on" : "share-off");
            if (!preview) {
                shareToggle.IsChecked = smbQuickToggle.IsChecked = next;
                shareStatus.Text = smbQuickStatus.Text = next ? "正在開啟共享…" : "正在關閉共享…";
                shareStatus.Res(TextBlock.ForegroundProperty, "Busy");
                smbQuickStatus.Res(TextBlock.ForegroundProperty, "Busy");
            } else {
                smbQuickToggle.IsChecked = shareEnabled;
            }
        };
        Avalonia.Automation.AutomationProperties.SetName(vpnQuickToggle, "經 USB 代理 聯網");
        Avalonia.Automation.AutomationProperties.SetName(sshQuickToggle, "OpenSSH (sshd)");
        vpnQuickToggle.IsCheckedChanged += (_, _) => ToggleVPNQuick();
        sshQuickToggle.IsCheckedChanged += (_, _) => ToggleSSHQuick();
        startup.Click += (_, _) => {
            if (preview) { Send("startup-on"); return; }
            if (startupPendingID != "") return;
            startupRequested = startup.IsChecked == true;
            startupPendingID = Guid.NewGuid().ToString("N");
            startup.IsEnabled = false;
            SetNotice("正在儲存並核對開機啟動設定…");
            DesktopClient.SendRaw(JsonSerializer.Serialize(new {
                action = startupRequested ? "startup-on" : "startup-off", id = startupPendingID
            }));
        };
        networkOnly.Click += (_, _) => {
            if (preview) { networkOnly.IsChecked = networkOnlyEnabled; return; }
            if (networkOnlyPendingID != "") return;
            networkOnlyRequested = networkOnly.IsChecked == true;
            networkOnlyPendingID = Guid.NewGuid().ToString("N");
            networkOnly.IsEnabled = false;
            SetNotice("正在儲存「僅保留網路連線」設定…");
            DesktopClient.SendRaw(JsonSerializer.Serialize(new {
                action = networkOnlyRequested ? "network-only-on" : "network-only-off", id = networkOnlyPendingID
            }));
        };
        Opened += (_, _) => { PreviewWindowArgs(); UpdateResponsiveLayout(); if (!preview && !Program.StartHidden) { DesktopClient.Send(new { action = "ready" }); RefreshOverviewData(); } if (Program.SecurityPreview) SeedSecurityPreview(); if (Program.SecuritySmoke) Dispatcher.UIThread.Post(RunSecuritySmoke, DispatcherPriority.Background); if (Program.SMBWireSmoke) Dispatcher.UIThread.Post(OpenSMBManager, DispatcherPriority.Background); if (Program.ConnectionSmoke) Dispatcher.UIThread.Post(RunConnectionSmoke, DispatcherPriority.Background); if (Program.SecurityWireSmoke) Dispatcher.UIThread.Post(StartSecurityWireSmoke, DispatcherPriority.Background); if (Program.ProcessPreview) Dispatcher.UIThread.Post(() => OpenSecurity(TasksTab), DispatcherPriority.Background); if (Program.ProcessSmoke) Dispatcher.UIThread.Post(RunProcessSmoke, DispatcherPriority.Background); };
        Closed += (_, _) => CancelProgramExitConfirmation();

        ApplyConnectionSummary(0);
        if (preview) SeedPreview();
        else if (!Program.NoBackendReader) _ = Task.Run(ReadBackend);
    }

    static void AddAt(Grid grid, Control child, int row) { Grid.SetRow(child, row); grid.Children.Add(child); }

    StackPanel bodyHost = null!;
    Grid overview = null!;
    Control hero = null!;
    Border hostCard = null!, settingsBorder = null!;
    Grid connectionColumn = null!, settingsList = null!;
    int leftDensity = -1, rightDensity = -1, chromeDensity = -1;
    bool fitting, fitScheduled;

    void ScheduleFit()
    {
        if (fitScheduled) return;
        fitScheduled = true;
        Dispatcher.UIThread.Post(() => { fitScheduled = false; FitBodyToViewport(); }, DispatcherPriority.Loaded);
    }

    const double BodyMaxWidth = 1160, ChartMin = 140, ChartMax = 400, ChartCompact = 200;

    internal void FitBodyToViewport()
    {
        if (fitting) return;
        fitting = true;
        try
        {
            ApplyChrome();
            var banner = backendFailureBanner.IsVisible ? backendFailureBanner.Bounds.Height + Scale.Gutter : 0;
            var available = Math.Max(0, bodyScroll.Viewport.Height - banner);
            if (compactLayout == false && available > 0 && bodyScroll.Viewport.Width > 0)
            {
                trafficChart.Height = ChartMin;
                var natural = 0.0;
                for (var level = 0; level <= 2; level++)
                {
                    ApplyLeft(level); ApplyRight(level, false); UpdateLayout();
                    natural = body.DesiredSize.Height;
                    if (natural <= available + .5) break;
                }
                trafficChart.Height = Math.Floor(Math.Clamp(ChartMin + available - natural - 1, ChartMin, ChartMax));
            }
            else { ApplyLeft(0); ApplyRight(0, false); trafficChart.Height = ChartCompact; }
        }
        finally { fitting = false; }
    }

    void RefitIfOverflow()
    {
        if (compactLayout != false || (leftDensity >= 2 && rightDensity >= 2)) return;
        var banner = backendFailureBanner.IsVisible ? backendFailureBanner.Bounds.Height + Scale.Gutter : 0;
        if (body.DesiredSize.Height > bodyScroll.Viewport.Height - banner + .5) FitBodyToViewport();
    }

    void ApplyChrome()
    {
        var level = compactLayout != false ? 0 : ClientSize.Height < 600 ? 2 : ClientSize.Height < 720 ? 1 : 0;
        if (level == chromeDensity) return;
        chromeDensity = level;
        var custom = UsesCustomTitleBar;
        root.Margin = new Thickness(Scale.Margin, custom ? 8 : level == 2 ? Scale.Medium : Scale.Margin, Scale.Margin, level == 2 ? Scale.Small : Scale.Margin);
        root.RowDefinitions = new RowDefinitions(level switch { 0 => "Auto,14,*", 1 => "Auto,10,*", _ => "Auto,6,*" });
        overview.RowDefinitions = new RowDefinitions(level switch { 0 => "*,10,Auto", 1 => "*,8,Auto", _ => "*,6,Auto" });
    }

    void ApplyLeft(int level)
    {
        if (leftDensity == level) return;
        leftDensity = level;
        bodyHost.Spacing = level switch { 0 => Scale.Regular, 1 => Scale.Medium, _ => Scale.Small };
        var cardPad = level switch { 0 => 18, 1 => 12, _ => 8 };
        leftBento.Padding = new Thickness(cardPad, level == 0 ? 16 : cardPad, cardPad, level == 0 ? 14 : cardPad);
        hostCard.Padding = new Thickness(0, 0, 0, level == 0 ? Scale.Small : Scale.Tight);
        heroDevices.IsVisible = level < 2;
        overviewUsbScroll.MaxHeight = level == 0 ? 74 : level == 1 ? 54 : 38;
        macStatus.SetDensity(level); ipadStatus.SetDensity(level);
    }

    void ApplyRight(int level, bool equal)
    {
        if (rightDensity == level) return;
        rightDensity = level;
        var pad = level switch { 0 => 16, 1 => 12, _ => 8 };
        peersBento.Padding = new Thickness(pad, level == 0 ? 8 : 4);
        servicesBento.Padding = new Thickness(pad, level == 0 ? 10 : 6);
        rightColumn.RowDefinitions = new RowDefinitions(level switch { 0 => "Auto,12,Auto", 1 => "Auto,8,Auto", _ => "Auto,6,Auto" });
        RebuildBodyGrid();
    }

    void UpdateResponsiveLayout()
    {
        var compact = ClientSize.Width < 880;
        if (compactLayout == compact) { if (ClientSize.Height > 0) ApplyChromeIfChanged(); return; }
        compactLayout = compact;
        leftDensity = rightDensity = -1;
        RebuildBodyGrid();
        ScheduleFit();
    }

    void ApplyChromeIfChanged()
    {
        var level = compactLayout != false ? 0 : ClientSize.Height < 600 ? 2 : ClientSize.Height < 720 ? 1 : 0;
        if (level != chromeDensity) ScheduleFit();
    }

    void RebuildBodyGrid()
    {
        if (compactLayout is not { } compact) return;
        body.ColumnDefinitions = new ColumnDefinitions(compact ? "*" : "7*,16,5.2*");
        body.RowDefinitions = new RowDefinitions(compact ? "Auto,16,Auto" : "Auto");
        Grid.SetColumn(leftColumn, 0); Grid.SetRow(leftColumn, 0);
        Grid.SetColumn(rightColumn, compact ? 0 : 2); Grid.SetRow(rightColumn, compact ? 2 : 0);
    }

    async Task ReadBackend()
    {
        try
        {
            using var input = new StreamReader(Console.OpenStandardInput(), System.Text.Encoding.UTF8);
            string? line;
            while ((line = await input.ReadLineAsync()) != null)
            {
                using var json = JsonDocument.Parse(line);
                await Dispatcher.UIThread.InvokeAsync(() => Update(json.RootElement), DispatcherPriority.Background);
            }
        }
        catch (Exception) { }
        finally { Dispatcher.UIThread.Post(() => { backendEnded = true; Close(); }); }
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (KeepInTray && !backendEnded && e.CloseReason is WindowCloseReason.WindowClosing or WindowCloseReason.Undefined)
        {
            e.Cancel = true;
            HideToTray();
        }
        base.OnClosing(e);
    }

    internal void PrepareHidden()
    {
        ApplyTemplate();
        Measure(new Size(Width, Height));
        DesktopClient.Send(new { action = "ready" });
    }

    bool overviewRefreshed;
    void RefreshOverviewData()
    {
        if (preview || overviewRefreshed) return;
        overviewRefreshed = true;
        RequestVPN("vpn-refresh");
        SSHRequest("openssh-refresh");
        SendSecurity(new { action = "security-refresh" });
    }

    void ShowFromTray(string requestID)
    {
        ShowInTaskbar = true;
        Show();
        WindowState = WindowState.Normal;
        WindowFit.Refit(this);
        Activate();
        RefreshOverviewData();
        if (requestID.Length > 0 && IsVisible)
            DesktopClient.Send(new { action = "window-shown", id = requestID });
    }

    void HideToTray()
    {
        foreach (var window in OwnedWindows.ToArray()) window.Close();
        CloseAllPages();
        Hide();
    }

    // ---------- sections ----------

    Control Header()
    {
        using var brandStream = Avalonia.Platform.AssetLoader.Open(new Uri("avares://USBLink.Desktop/Assets/usb-link.png"));
        var mark = new Image { Width = 28, Height = 28, Stretch = Stretch.Uniform,
            Source = new Avalonia.Media.Imaging.Bitmap(brandStream) };

        var version = new Border
        {
            Padding = new Thickness(7, 2), CornerRadius = new CornerRadius(99),
            Child = versionText, VerticalAlignment = VerticalAlignment.Center
        }.Res(Border.BackgroundProperty, "IdleSoft");
        headerDot.Res(Border.BackgroundProperty, "Idle");
        headerStatusBadge = new Border
        {
            Padding = new Thickness(8, 2), CornerRadius = new CornerRadius(99), BorderThickness = new Thickness(1),
            Cursor = new Cursor(StandardCursorType.Hand), IsVisible = false, VerticalAlignment = VerticalAlignment.Center,
            Child = Row(5, headerDot, headerPeerCount)
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        ToolTip.SetTip(headerStatusBadge, "返回連線總覽");
        headerStatusBadge.PointerPressed += (_, e) => { if (e.GetCurrentPoint(headerStatusBadge).Properties.IsLeftButtonPressed) { ShowOverview(); e.Handled = true; } };

        var name = Label("USB Link", Scale.Title3, FontWeight.SemiBold);
        var brand = Row(10, mark, name, version, headerStatusBadge);
        brand.HorizontalAlignment = HorizontalAlignment.Left;
        var nav = NavBar();
        var quick = QuickJumpTrigger();
        quick.HorizontalAlignment = HorizontalAlignment.Right;
        quick.Margin = new Thickness(0, 0, 8, 0);
        SizeChanged += (_, _) =>
        {
            name.IsVisible = version.IsVisible = ClientSize.Width >= 880;
            quick.IsVisible = ClientSize.Width >= 980;
            headerStatusBadge.IsVisible = current != null && ClientSize.Width >= 920;
        };
        return WithWindowChrome(new Panel { Children = { brand, nav, quick } });
    }

    Control HeroCard()
    {
        addressValue.FontWeight = FontWeight.Bold; addressValue.LetterSpacing = -1;
        addressValue.Cursor = new Cursor(StandardCursorType.Hand);
        ToolTip.SetTip(addressValue, "點擊複製主機地址");
        addressValue.PointerPressed += (_, _) => Copy(WindowsHostIp, "主機地址");
        var copyAddress = IconButton(Icons.Copy, "複製主機地址", () => Copy(WindowsHostIp, "主機地址"));
        copyAddress.VerticalAlignment = VerticalAlignment.Center;
        var caption = Row(Scale.Small, Label("Windows 主機地址", Scale.Callout, FontWeight.SemiBold, "Muted"), chip);
        var address = Row(Scale.Small, addressValue, copyAddress);
        heroDevices.TextTrimming = TextTrimming.CharacterEllipsis;
        var text = Column(Scale.Tight, caption, address, heroDevices);
        text.VerticalAlignment = VerticalAlignment.Center;

        ratioMacBar.Res(Border.BackgroundProperty, "Accent");
        ratioIpadBar.Res(Border.BackgroundProperty, "Olive");
        ratioTrack.Children.Add(ratioMacBar);
        Grid.SetColumn(ratioIpadBar, 2); ratioTrack.Children.Add(ratioIpadBar);
        ratioTrack.ClipToBounds = true;
        ratioTrack.Res(Border.BackgroundProperty, "IdleSoft");
        ratioTrack.SizeChanged += (_, _) => UpdateThroughputSummary();

        var totalRow = Row(Scale.Snug, totalThroughputValue, WithMargin(totalThroughputState, new Thickness(0, 0, 0, 4)));
        totalThroughputState.VerticalAlignment = VerticalAlignment.Bottom;
        var ratioLabels = Columns("*,Auto", ratioMacText, ratioIpadText);
        var throughput = SubCard(Column(5,
            Label("即時總吞吐", Scale.Callout, FontWeight.SemiBold, "Muted"),
            totalRow,
            ratioTrack,
            ratioLabels), new Thickness(14, 10));
        throughput.MinWidth = 204;
        throughput.VerticalAlignment = VerticalAlignment.Center;

        var grid = Columns("*,16,Auto", text, Gap(), throughput);
        bool? stacked = null;
        grid.SizeChanged += (_, _) => {
            var narrow = grid.Bounds.Width < 540;
            if (stacked == narrow) return;
            stacked = narrow;
            grid.ColumnDefinitions = new ColumnDefinitions(narrow ? "*" : "*,16,Auto");
            grid.RowDefinitions = new RowDefinitions(narrow ? "Auto,10,Auto" : "Auto");
            Grid.SetRow(grid.Children[1], narrow ? 1 : 0); Grid.SetColumn(grid.Children[1], narrow ? 0 : 1);
            Grid.SetRow(throughput, narrow ? 2 : 0); Grid.SetColumn(throughput, narrow ? 0 : 2);
        };
        return hostCard = new Border { Child = grid, Padding = new Thickness(0, 0, 0, Scale.Small) };
    }

    readonly TextBlock heroDevices = Label("尚未連接裝置", Scale.Secondary, key: "Muted");
    readonly TrafficChart trafficChart = new() { Height = ChartMin };
    readonly ScrollViewer overviewUsbScroll = new() { MaxHeight = 74, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };

    void UpdateHeroDevices(DeviceStatusSnapshot d)
    {
        var parts = new List<string>();
        if (d.Mac.Connected) parts.Add("Mac " + d.Mac.PeerIPv4);
        if (d.IPad.Connected) parts.Add("iPad " + d.IPad.PeerIPv4);
        heroDevices.Text = parts.Count > 0 ? "已連線：" + string.Join("　·　", parts.Select(p => p.Trim())) : "Mac 與 iPad 經 USB 連到這個地址";
    }

    void UpdateThroughputSummary()
    {
        var macMbps = macStatus?.TotalMbps ?? 0;
        var ipadMbps = ipadStatus?.TotalMbps ?? 0;
        var total = macMbps + ipadMbps;
        totalThroughputValue.Text = total >= 100 ? $"{total:0}" : total >= 10 ? $"{total:0.0}" : $"{total:0.00}";
        totalThroughputState.Text = total > 0.05 ? "MB/s · 即時總吞吐" : "MB/s · 等待傳輸";
        totalThroughputState.Res(TextBlock.ForegroundProperty, total > 0.05 ? "Ink" : "Muted");
        ratioMacText.Text = $"Mac {macMbps:0.0} MB/s";
        ratioIpadText.Text = $"iPad {ipadMbps:0.0} MB/s";
        ratioMacBar.IsVisible = macMbps > 0;
        ratioIpadBar.IsVisible = ipadMbps > 0;
        ratioTrack.ColumnDefinitions[0].Width = new GridLength(macMbps, GridUnitType.Star);
        ratioTrack.ColumnDefinitions[1].Width = new GridLength(macMbps > 0 && ipadMbps > 0 ? 2 : 0);
        ratioTrack.ColumnDefinitions[2].Width = new GridLength(total > 0 ? ipadMbps : 1, GridUnitType.Star);
    }

    Control ConnectionCard()
    {
        macStatus = new DeviceStatusView("Mac", Send, Copy, "Accent");
        ipadStatus = new DeviceStatusView("iPad", Send, Copy, "Olive");
        macStatus.TrafficUpdated += UpdateThroughputSummary;
        ipadStatus.TrafficUpdated += UpdateThroughputSummary;
        trafficChart.Add(macStatus.History, "Accent"); trafficChart.Add(ipadStatus.History, "Olive");
        trafficChart.HoverSampleChanged += (secondsAgo, macVal, ipadVal) =>
        {
            chartReadout.Text = secondsAgo is int s
                ? $"{(s == 0 ? "現在" : $"{s} 秒前")} · Mac {macVal?.ToString("0.0") ?? "—"} · iPad {ipadVal?.ToString("0.0") ?? "—"} MB/s"
                : "MB/s · 上下行合計";
            chartReadout.Res(TextBlock.ForegroundProperty, secondsAgo.HasValue ? "Ink" : "Subtle");
        };
        Control Key(string name, string tone)
        {
            var item = new Button
            {
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 3),
                CornerRadius = new CornerRadius(99),
                Cursor = new Cursor(StandardCursorType.Hand),
                Content = Row(Scale.Snug,
                    new Border { Width = 8, Height = 8, CornerRadius = new CornerRadius(4), VerticalAlignment = VerticalAlignment.Center }.Res(Border.BackgroundProperty, tone),
                    Label(name, Scale.Callout, FontWeight.Medium, "Ink"))
            }.Res(Button.BackgroundProperty, "Field").Res(Button.BorderBrushProperty, "Stroke");
            item.Classes.Add("secondary");
            ToolTip.SetTip(item, $"點擊聚焦 {name} 曲線");
            Avalonia.Automation.AutomationProperties.SetName(item, "聚焦 " + name + " 傳輸曲線");
            item.Click += (_, _) => trafficChart.FocusTone = trafficChart.FocusTone == tone ? null : tone;
            return item;
        }
        var legend = Row(Scale.Snug, Key("Mac", "Accent"), Key("iPad", "Olive"));
        legend.VerticalAlignment = VerticalAlignment.Center;
        var title = Column(2, Label("傳輸速率", Scale.Title3, FontWeight.SemiBold), chartReadout);
        var head = Columns("*,Auto", title, legend);
        return connectionColumn = Rows("Auto,8,*", head, Gap(), trafficChart);
    }

    Grid LeftBentoColumn()
    {
        overviewUsbScroll.Content = overviewUsbRows;
        RenderOverviewUSBDevices([]);
        var refreshUsb = IconButton(Icons.Retry, "重新整理 USB 裝置", () => { if (!preview) SendSecurity(new { action = "security-refresh" }); });
        refreshUsb.Width = 24; refreshUsb.Height = 24;
        var openUsb = Action("診斷 →", () => OpenSecurity(DiagnosticsTab));
        openUsb.Height = 24; openUsb.Padding = new Thickness(9, 0);
        var usbHead = Columns("*,Auto,Auto", overviewUsbCount, refreshUsb, openUsb);
        usbHead.ColumnSpacing = 6;
        foreach (Control c in usbHead.Children) c.VerticalAlignment = VerticalAlignment.Center;
        var usbCard = new Border { Padding = new Thickness(0, Scale.Snug, 0, 0), Child = Column(4, usbHead, overviewUsbScroll) };
        var inner = Rows("Auto,Auto,10,*,Auto,Auto", hero, Rule(), Gap(), connectionCard, Rule(), usbCard);
        leftBento = Card(inner, new Thickness(18, 16, 18, 14));
        return Rows("*", leftBento);
    }

    Control QuickServiceRow(string icon, string iconTone, string iconBg, string title, TextBlock status, ToggleSwitch toggle, string actionTitle, Action open, Control? extra = null)
    {
        var openBtn = Action(actionTitle, open);
        openBtn.Height = 24; openBtn.Padding = new Thickness(9, 0);
        var head = Columns("Auto,*,Auto,Auto",
            IconTile.Make(icon, iconTone, iconBg, 30),
            WithMargin(Column(1, Label(title, Scale.Body, FontWeight.SemiBold), status), new Thickness(10, 0, 6, 0)),
            openBtn,
            toggle);
        head.ColumnSpacing = Scale.Snug;
        foreach (Control c in head.Children) c.VerticalAlignment = VerticalAlignment.Center;
        var content = extra == null ? (Control)head : Column(4, head, WithMargin(extra, new Thickness(40, 0, 0, 0)));
        return new Border { Padding = new Thickness(0, Scale.Tight, 0, Scale.Tight), Child = content };
    }

    Grid RightBentoColumn()
    {
        var urlBadge = new Border
        {
            CornerRadius = new CornerRadius(6), Padding = new Thickness(7, 2), HorizontalAlignment = HorizontalAlignment.Left,
            Cursor = new Cursor(StandardCursorType.Hand),
            Child = Row(5, Icons.Make(Icons.Copy, 11, "Accent"), smbQuickUrl)
        }.Res(Border.BackgroundProperty, "AccentSoft");
        ToolTip.SetTip(urlBadge, "點擊複製共享位址");
        urlBadge.PointerPressed += (_, _) => Copy(ShareUrl, "共享位址");

        var smbRow = QuickServiceRow(Icons.Folder, "Accent", "AccentSoft", "SMB 快速共享", smbQuickStatus, smbQuickToggle, "管理共享 →", OpenSMBManager, urlBadge);
        var vpnRow = QuickServiceRow(Icons.Globe, "Cyan", "IdleSoft", "經 USB 代理 聯網", vpnQuickStatus, vpnQuickToggle, "網路控制 →", () => OpenSecurity(TasksTab));
        var sshRow = QuickServiceRow(Icons.Terminal, "Ok", "OkSoft", "OpenSSH (sshd)", sshQuickStatus, sshQuickToggle, "SSH 設定 →", () => OpenSecurity(OpenSSHTab));
        SyncVPNQuick();
        SyncSSHQuick();

        peersBento = Card(Rows("Auto,Auto,Auto", macStatus.View, Rule(), ipadStatus.View), new Thickness(16, 8));
        servicesBento = Card(Rows("Auto,Auto,Auto,Auto,Auto", smbRow, Rule(), vpnRow, Rule(), sshRow), new Thickness(16, 10));
        return Rows("Auto,12,Auto", peersBento, Gap(), servicesBento);
    }

    Control SettingsCard()
    {
        var rows = new List<Control>();
        void Add(Control row) => rows.Add(row);
        Add(SettingRow.Toggle(Icons.Play, "開機自動啟動", "登入 Windows 後在背景待命", startup, tone: "TileGreen"));
        Add(SettingRow.Toggle(Icons.Usb, "僅保留網路連線", "避免 iPad 出現「信任這部電腦」提示", networkOnly,
            "封鎖 Windows 對此 iPad 的照片匯入與儲存空間瀏覽，避免出現「信任這部電腦」提示。\n關閉此開關、結束程式或解除安裝時會還原。", networkOnlyStatus, tone: "TileOrange"));
        var themeButtons = new List<(Button Btn, ThemeVariant Variant)>();
        void SyncThemeButtons()
        {
            var currentTheme = Application.Current?.RequestedThemeVariant ?? ThemeVariant.Default;
            foreach (var (b, v) in themeButtons)
            {
                var active = currentTheme == v;
                b.Res(Button.BackgroundProperty, active ? "PrimaryFill" : "Field");
                b.Res(Button.BorderBrushProperty, active ? "PrimaryFill" : "Stroke");
                if (b.Content is TextBlock lbl)
                {
                    lbl.Res(TextBlock.ForegroundProperty, active ? "PrimaryInk" : "Ink");
                    lbl.FontWeight = active ? FontWeight.SemiBold : FontWeight.Medium;
                }
            }
        }
        Button ThemeBtn(string text, ThemeVariant variant)
        {
            var b = Action(text, () =>
            {
                if (Application.Current is { } app) app.RequestedThemeVariant = variant;
                SyncThemeButtons();
            });
            b.Height = 28;
            b.Padding = new Thickness(12, 0);
            themeButtons.Add((b, variant));
            return b;
        }
        var themeRow = Row(6, ThemeBtn("跟隨系統", ThemeVariant.Default), ThemeBtn("淺色", ThemeVariant.Light), ThemeBtn("深色", ThemeVariant.Dark));
        SyncThemeButtons();
        Add(SettingRow.Custom(Icons.Sun, "外觀主題", "切換淺色、深色或跟隨系統外觀", themeRow, tone: "TileBlue"));
        var title = WithMargin(Label("一般偏好", Scale.Title3, FontWeight.SemiBold), new Thickness(Scale.Medium, 0, 0, Scale.Snug));
        settingsList = SettingRow.List(rows.ToArray());
        return settingsBorder = Card(Rows("Auto,Auto", title, settingsList), new Thickness(Scale.Small, Scale.Medium, Scale.Small, Scale.Small));
    }

    Control Footer()
    {
        var background = Label("關閉視窗後縮至托盤，連線繼續運作 · 要退出請用托盤圖示選單的「退出程序」", Scale.Secondary, key: "Subtle");
        background.VerticalAlignment = VerticalAlignment.Center; background.TextWrapping = TextWrapping.Wrap; background.TextTrimming = TextTrimming.None;
        background.HorizontalAlignment = HorizontalAlignment.Right; background.TextAlignment = TextAlignment.Right;

        background.MaxWidth = 460;
        var grid = Columns("*,Auto", noticeBar, background);
        noticeBar.HorizontalAlignment = HorizontalAlignment.Left;
        noticeBar.Margin = new Thickness(0, 0, Scale.Regular, 0);
        automaticIsolationStatus.TextWrapping = programExitStatus.TextWrapping = TextWrapping.Wrap;
        automaticIsolationStatus.IsVisible = programExitStatus.IsVisible = false;
        return Column(4, automaticIsolationStatus, programExitStatus, grid);
    }

    void RequestProgramExit()
    {
        if (preview) { SetNotice("介面預覽，不會停止連線或修改系統。"); return; }
        if (programExitAwaiting) return;
        foreach (var window in OwnedWindows.ToArray()) window.Close();
        CloseAllPages();
        if (programExitID == "" || programExitPhase == "failed") programExitID = Guid.NewGuid().ToString("N");
        programExitPhase = "requesting";
        programExitAwaiting = true; programExitCommitSent = false;
        bodyScroll.IsEnabled = false;
        programExitStatus.Text = "正在要求停止連線，核對恢復完成後才會退出…";
        programExitStatus.IsVisible = true;
        SendProgramExitRequest("exit-program");
        HideForProgramExit();
    }

    bool exitHidden;
    void HideForProgramExit()
    {
        exitHidden = true;
        if (!preview) Hide();
    }
    void ShowAfterProgramExitProblem()
    {
        if (!exitHidden) return;
        exitHidden = false;
        Show(); WindowState = WindowState.Normal; WindowFit.Refit(this); Activate();
    }

    void CancelProgramExitConfirmation()
    {
        programExitConfirmationTimer?.Stop(); programExitConfirmationTimer = null;
        programExitConfirmationGeneration++;
    }

    void SendProgramExitRequest(string action)
    {
        CancelProgramExitConfirmation();
        var generation = programExitConfirmationGeneration;
        var id = programExitID;
        programExitConfirmationTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        programExitConfirmationTimer.Tick += (_, _) => ExpireProgramExitConfirmation(id, generation);
        programExitConfirmationTimer.Start();
        try { if (!preview) DesktopClient.SendRaw(JsonSerializer.Serialize(new { action, id })); }
        catch { ExpireProgramExitConfirmation(id, generation); }
    }

    void ExpireProgramExitConfirmation(string id, long generation)
    {
        if (id != programExitID || generation != programExitConfirmationGeneration || !programExitAwaiting) return;
        CancelProgramExitConfirmation();
        programExitAwaiting = programExitCommitSent = false;
        programExitStatus.Text = "未能確認退出要求，程序仍保留。請從托盤圖示選單再次選擇「退出程序」重試；這不代表恢復已完成。";
        programExitStatus.IsVisible = true;
        ShowAfterProgramExitProblem();
    }

    void UpdateNetworkOnly(JsonElement n, bool stopping)
    {
        string NS(string k) => n.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        bool NB(string k) => n.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.True;
        int NI(string k) => n.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : 0;
        bool rejected = networkOnlyPendingID != "" && NS("rejected_id") == networkOnlyPendingID;
        if (rejected || (networkOnlyPendingID != "" && NS("request_id") == networkOnlyPendingID && !NB("busy"))) networkOnlyPendingID = "";
        networkOnlyEnabled = NB("enabled");
        networkOnly.IsChecked = networkOnlyPendingID != "" ? networkOnlyRequested : NB("busy") ? NB("requested") : networkOnlyEnabled;
        networkOnly.IsEnabled = networkOnlyPendingID == "" && !NB("busy") && !stopping;
        var error = NS("error");
        var failure = error != "" || NB("restore_pending");
        string text;
        if (NB("restore_pending")) text = "照片介面尚未確認還原：" + (error != "" ? error : "待確認") + "。請重試或退出程序後再確認。";
        else if (failure) text = "未能完整封鎖：" + error + "。受影響的介面保持原狀。";
        else if (!networkOnlyEnabled) text = NB("restoring") ? "正在還原照片與儲存空間存取…" : "已關閉";
        else if (NB("effective")) text = $"已封鎖照片與儲存空間（已套用 {NI("known_applied")}/{NI("known_nodes")} 個介面）";
        else if (NI("known_nodes") > 0) text = $"已開啟，正在核對 {NI("known_nodes")} 個介面…";
        else text = "已開啟，首次連線時自動套用";
        networkOnlyStatus.Text = text;
        networkOnlyStatus.IsVisible = true;
        networkOnlyStatus.Res(TextBlock.ForegroundProperty, failure ? "Warn" : networkOnlyEnabled && NB("effective") ? "Ok" : "Subtle");
        if (rejected) SetNotice("上一項設定仍在處理，這次操作未執行；請稍候再試。");
    }

    void UpdateProgramLifecycle(JsonElement d)
    {
        if (d.TryGetProperty("default_network_isolation", out var isolation) && isolation.ValueKind == JsonValueKind.Object)
        {
            string S(string k) => isolation.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            bool B(string k) => isolation.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.True;
            var phase = S("phase");
            var failure = S("error") != "" || phase == "recovery_pending";
            automaticIsolationStatus.IsVisible = true;
            automaticIsolationStatus.Text = failure ? "自動連線策略尚未完成，恢復狀態需要處理。Apple 服務：" + (B("amds_restored") ? "已恢復" : "待確認") + "；照片介面：" + (B("photo_restored") ? "已恢復" : "待確認") + "；舊照片策略：" + (B("policy_restored") ? "已恢復" : "待確認") + "。"
                : phase == "restored" && B("restored") ? "Apple 服務、照片介面與舊照片策略均已恢復。"
                : phase is "restoring" or "recovering_previous" || B("busy") ? "正在恢復 Apple 服務與照片介面，尚未確認完成。"
                : phase == "running" ? "自動連線策略 · Apple 服務：" + (B("amds_effective") ? "已暫停" : "待確認") + "；照片介面：" + (!networkOnlyEnabled ? "已關閉" : B("photo_effective") ? "已隔離" : "等候適用裝置") + "。退出程序時恢復。"
                : "自動連線策略尚未就緒，恢復狀態待確認。";
            automaticIsolationStatus.Res(TextBlock.ForegroundProperty, failure ? "Warn" : "Muted");
        }
        if (!d.TryGetProperty("program_exit", out var exit) || exit.ValueKind != JsonValueKind.Object) return;
        string E(string k) => exit.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        var phaseExit = E("phase");
        if (phaseExit == "idle" || programExitAwaiting && E("request_id") != programExitID) return;
        if (!programExitCommitSent) CancelProgramExitConfirmation();
        programExitPhase = phaseExit;
        programExitStatus.IsVisible = true;
        programExitStatus.Text = phaseExit == "failed" ? "恢復尚未完成，程序仍保留，USB 連線已停止。可從托盤圖示選單再次選擇「退出程序」重試恢復。"
            : phaseExit == "ready" ? programExitAwaiting ? "已停止連線並確認恢復，正在完成退出。" : "恢復已確認，退出尚未完成；可從托盤圖示選單再次選擇「退出程序」重試確認。"
            : phaseExit == "restoring" ? "USB 連線已停止，正在恢復 Apple 服務、照片介面與網路設定…"
            : "正在停止 USB 連線，完成後會恢復設定…";
        if (phaseExit == "failed") { CancelProgramExitConfirmation(); programExitAwaiting = programExitCommitSent = false; }
        if (phaseExit == "failed") ShowAfterProgramExitProblem();
        if (phaseExit == "ready" && programExitAwaiting && !programExitCommitSent && E("request_id") == programExitID)
        {
            programExitCommitSent = true;
            SendProgramExitRequest("exit-program-commit");
        }
    }

    static TextBlock WithWrap(TextBlock t, double width) { t.TextWrapping = TextWrapping.Wrap; t.MaxWidth = width; return t; }

    // ---------- settings & diagnostics page ----------

    void OpenDetails()
    {
        if (detailWindow != null) { detailWindow.Activate(); return; }
        var copy = Action("複製診斷紀錄", () => Copy(detailText, "診斷內容"), Icons.Copy);
        var diagnostics = SubCard(detailRows, new Thickness(12, 8));
        var debugDetails = new Expander { Header = "詳細診斷 / 調試資訊", IsExpanded = false, HorizontalAlignment = HorizontalAlignment.Stretch, Content = diagnostics };
        var debugCard = Card(Column(8,
            Columns("*,Auto", Column(2, Label("底層診斷與事件流", Scale.Title3, FontWeight.SemiBold), Hint("即時紀錄 USB 協商、IPv4 驗證與服務狀態，供排錯使用。")), copy),
            debugDetails), new Thickness(Scale.Inset));

        var scaleNote = Label("", Scale.Callout, key: "Muted");
        void ShowScale()
        {
            var screen = Screens.ScreenFromWindow(this)?.Scaling ?? 0;
            scaleNote.Text = $"介面縮放：{RenderScaling * 100:0}%　·　此螢幕的 Windows 顯示縮放：{(screen > 0 ? (screen * 100).ToString("0") + "%" : "未知")}";
            scaleNote.Res(TextBlock.ForegroundProperty, OperatingSystem.IsWindows() && screen > 0 && Math.Abs(screen - RenderScaling) > .01 ? "Warn" : "Muted");
        }
        EventHandler onScaling = (_, _) => ShowScale();
        ShowScale(); ScalingChanged += onScaling;

        var sections = new List<Control>
        {
            AppWindow.Header("偏好設定與網路診斷", "管理啟動行為、iPad 網路隔離、介面主題與 Mac 網路共享。"),
            settingsCard,
            InternetSection(),
#if USBLINK_LOCAL_DIAGNOSTICS
            LocalDiagnosticsSection(),
#endif
            debugCard,
            WithMargin(scaleNote, new Thickness(Scale.Small, Scale.Tight, 0, 0)),
            Gap(Scale.Small),
        };
        var content = Column(Scale.Gutter, sections.ToArray());
        content.MaxWidth = 840;
        content.HorizontalAlignment = HorizontalAlignment.Stretch;
        var scroll = new ScrollViewer { Content = content, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
        detailWindow = NewPage("details", "設定", 560, 520, keepAlive: true);
        detailWindow.Content = AppWindow.Page(null, scroll);
        detailWindow.Closed += (_, _) =>
        {
            ScalingChanged -= onScaling;
            scroll.Content = null; diagnostics.Child = null;
#if USBLINK_LOCAL_DIAGNOSTICS
            localDiagnosticsRefresh = null;
            localTrustExperimentRefresh = null;
#endif
            content.Children.Clear(); detailWindow = null;
        };
        RenderDetails();
        detailWindow.Show(this);
    }

    void RenderDetails()
    {
#if USBLINK_LOCAL_DIAGNOSTICS
        localDiagnosticsRefresh?.Invoke();
#endif
        var lines = new List<string>();
        if (detailText.Trim() == "")
        {
            lines.Add("尚無診斷資料；連接裝置後會自動更新。");
        }
        else
        {
            foreach (var raw in detailText.Replace("\r", "").Split('\n'))
            {
                var line = raw.Trim();
                if (line != "" || lines.Count > 0) lines.Add(line);
            }
        }
        for (var index = 0; index < lines.Count; index++)
        {
            var line = lines[index];
            if (index < detailRows.Children.Count && detailRows.Children[index].Tag is DiagnosticLineView previous && previous.Update(line)) continue;
            var currentLine = new DiagnosticLineView(line);
            if (index < detailRows.Children.Count) detailRows.Children[index] = currentLine.View;
            else detailRows.Children.Add(currentLine.View);
        }
        while (detailRows.Children.Count > lines.Count) detailRows.Children.RemoveAt(detailRows.Children.Count - 1);
    }

    // ---------- state ----------

    static Tone ToneOf(string title, string device)
    {
        if (title.Contains("問題")) return Tone.Error;
        if (title.Contains("已停止") || title.Contains("拒絕") || title.Contains("暫停")) return Tone.Warn;
        if (title == "" || title.Contains("等候 USB")) return Tone.Idle;
        if (title.StartsWith("正在") || title.Contains("等候")) return Tone.Busy;
        return device == "" ? Tone.Busy : Tone.Ok;
    }

    void ApplyConnectionSummary(int connected, int connecting = 0, bool error = false)
    {
        var color = connected > 0 ? "Ok" : connecting > 0 ? "Warn" : error ? "Error" : "Idle";
        var summary = connected > 0 ? $"已連線 · {connected} 台裝置" : connecting > 0 ? $"正在連線 · {connecting} 台裝置" : error ? "連線異常" : "等候裝置";
        chip.Set(color, summary);
        headerDot.Res(Border.BackgroundProperty, color);
        headerPeerCount.Text = connected > 0 ? $"{connected} 台在線" : connecting > 0 ? "連線中" : error ? "異常" : "待命";
        headerPeerCount.Res(TextBlock.ForegroundProperty, color == "Idle" ? "Muted" : color);
    }

    void SeedPreview()
    {
        using var json = JsonDocument.Parse("""
        {"event":"status","windows_ipv4":"10.6.9.1","devices":[
          {"device":"Mac","title":"Mac USB 已連接","connected":true,"peer_ipv4":"10.6.9.2","peer_address_state":"已確認","tx":1027.2,"rx":25.6,"speed":"USB 協商速率：SuperSpeed","latency":"HTTP 往返 · 1.2 ms","benchmark_available":true,"benchmark_url":"http://10.6.9.1:10690/speed/","benchmark_summary":"在 Mac 瀏覽器開啟下方網址測速，無需安裝程式。"},
          {"device":"iPad","title":"iPad 的 USB IPv4 通信已驗證","connected":true,"peer_ipv4":"10.6.9.3","peer_address_state":"已確認","tx":512,"rx":12.8,"speed":"USB 協商速率：SuperSpeed","latency":"HTTP 往返 · 2.4 ms","benchmark_url":"http://10.6.9.1:58723/speed/","benchmark_summary":"在 iPad 瀏覽器開啟下方網址測速，無需安裝程式。"}
        ],"detail":"Mac USB\n通信驗證：已驗證 IPv4 往返\n\niPad USB\n通信驗證：已驗證 IPv4 往返","share_ready":true,"share_enabled":true,"startup":true,"network_only":{"enabled":true,"effective":true,"known_nodes":1,"known_applied":1}}
        """);
        Update(json.RootElement);
        macStatus.SeedTraffic(128, 3); ipadStatus.SeedTraffic(64, 1.6);
        sshInstalled = true; sshRunning = false; SyncSSHQuick();
        ReceiveVPN(false, "ss", "8889", [], true, hasPassword: false);
        using var sampleUsb = JsonDocument.Parse("""[{"name":"Mac · USB Link 連線介面（範例）","display_kind":"link","types":["composite","network"]},{"name":"Portable SSD（範例）","types":["storage"],"usb":{"speed":"10 Gbps"}} ]""");
        RenderOverviewUSBDevices(sampleUsb.RootElement.EnumerateArray().ToArray());
        SetNotice("介面預覽數據，不代表實測速率。");
    }

    void UpdateShare()
    {
        shareToggle.IsChecked = shareEnabled;
        shareToggle.IsEnabled = shareReady || shareEnabled;
        shareStatus.Text = shareEnabled ? (shareReady ? "已開啟 · USB 對端可存取" : "已開啟 · 等候 USB 連線") : (shareReady ? "已就緒，尚未開啟" : "請先連接 USB 裝置");
        if (nativeSMB) { shareToggle.IsEnabled = true; shareStatus.Text = shareProblem != "" ? "Windows SMB · 需要處理" : !shareReady ? "Windows SMB · 服務未就緒" : shareEnabled ? "Windows SMB · 持續共享" : "Windows SMB · 共享已關閉"; }
        ToolTip.SetTip(shareStatus, shareProblem != "" ? shareProblem : shareStatus.Text);
        shareStatus.Res(TextBlock.ForegroundProperty, shareProblem != "" ? "Warn" : shareEnabled && shareReady ? "Ok" : "Muted");
        smbQuickToggle.IsChecked = shareEnabled;
        smbQuickToggle.IsEnabled = shareToggle.IsEnabled;
        smbQuickStatus.Text = shareStatus.Text;
        smbQuickStatus.Res(TextBlock.ForegroundProperty, shareProblem != "" ? "Warn" : shareEnabled && shareReady ? "Ok" : "Muted");
        smbQuickUrl.Text = ShareUrl;
    }

    void Update(JsonElement d)
    {
        string S(string k) => d.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        bool B(string k) => d.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.True;
        if (S("event") == "program-exit-request") { RequestProgramExit(); return; }
        if (S("event") == "program-exit-result")
        {
            if (S("request_id") != programExitID || programExitID == "") return;
            CancelProgramExitConfirmation();
            programExitAwaiting = programExitCommitSent = false;
            programExitStatus.Text = "未能確認退出要求，程序仍保留。請從托盤圖示選單再次選擇「退出程序」重試。";
            programExitStatus.IsVisible = true;
            ShowAfterProgramExitProblem();
            return;
        }
        if (S("event") == "program-exit-complete")
        {
            if (S("request_id") == programExitID && programExitCommitSent && !preview)
                (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown();
            return;
        }
        if (S("event") == "backend-unavailable") { if (!programExitCommitSent) ShowAfterProgramExitProblem(); MarkBackendUnavailable(S("code")); return; }
        if (S("event") == "shutdown") { (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown(); return; }
        if (S("event") == "show") { ShowFromTray(S("request_id")); return; }
#if USBLINK_LOCAL_DIAGNOSTICS
        if (S("event") == "local-control-result") { UpdateLocalControlResult(d); return; }
#endif
        if (backendUnavailable)
        {
            if (S("event") != "status" || S("version") == "") return;
#if USBLINK_LOCAL_DIAGNOSTICS
            localDiagnosticsPendingID = "";
            photoIsolationPendingID = "";
            ResetTrustExperimentWaits();
#endif
            backendUnavailable = false;
            backendFailureBanner.IsVisible = false;
            body.IsEnabled = true;
        }
#if USBLINK_LOCAL_DIAGNOSTICS
        UpdateLocalDiagnostics(d);
#endif
        UpdateInternet(d);
        if (S("version") != "") versionText.Text = verifiedBackendVersion = S("version");
        if (S("event") == "update-notice") { ShowUpdateNotice(d); return; }
        if (S("event") == "smb-account") { UpdateSMBAccount(d); return; }
        if (S("event") == "share-folders") { UpdateShareFolders(d); return; }
        if (S("event") is "vpn" or "vpn-state") { UpdateVPN(d); return; }
        if (S("event") == "vpn-permission-request") { ShowVPNRequest(d); return; }
        if (S("event") == "gateway-request") { ShowGatewayRequest(d); return; }
        if (S("event") == "gateway") { UpdateGateway(d); return; }
        if (S("event") == "ssh-connection-request") { ShowSSHRequest(d); return; }
        if (S("event") == "openssh") { UpdateOpenSSH(d); return; }
        if (S("event") == "security") { UpdateSecurity(d); return; }
        if (d.TryGetProperty("network_only", out var networkOnlyState) && networkOnlyState.ValueKind == JsonValueKind.Object) UpdateNetworkOnly(networkOnlyState, B("stopping"));
        UpdateProgramLifecycle(d);
        bodyScroll.IsEnabled = !B("stopping") && programExitPhase == "idle" && !programExitAwaiting;
        footerControl.IsEnabled = !B("stopping") || programExitPhase != "idle";

        if (S("windows_ipv4") != "") { WindowsHostIp = S("windows_ipv4"); ShareUrl = S("share_url") != "" ? S("share_url") : "smb://" + WindowsHostIp; addressValue.Text = WindowsHostIp; shareUrlValue.Text = ShareUrl; }
        var devices = DeviceStatusSnapshot.Parse(d);
        macStatus.Update(devices.Mac); ipadStatus.Update(devices.IPad); UpdateHeroDevices(devices); UpdateGatewayDevices(devices);
        UpdateThroughputSummary();
        ApplyConnectionSummary(devices.ConnectedCount, devices.ConnectingCount, devices.HasError);
        Dispatcher.UIThread.Post(RefitIfOverflow, DispatcherPriority.Loaded);

        SetNotice(S("notice"));
        var detail = S("detail");
        if (S("share_problem") != "") detail += "\r\nWindows SMB：" + S("share_problem");
        if (detail != detailText) { detailText = detail; if (detailWindow != null) RenderDetails(); }

        bool startupRejected = startupPendingID != "" && S("startup_rejected_id") == startupPendingID;
        if (startupRejected || (startupPendingID != "" && S("startup_request_id") == startupPendingID && !B("startup_busy")))
            startupPendingID = "";
        startup.IsChecked = startupPendingID != "" ? startupRequested
            : B("startup_busy") ? B("startup_requested") : B("startup");
        startup.IsEnabled = startupPendingID == "" && !B("startup_busy") && !B("stopping");
        if (startupPendingID != "") SetNotice("正在儲存並核對開機啟動設定…");
        else if (startupRejected) SetNotice("上一項開機設定仍在處理，這次操作未執行；請稍候再試。");
        shareReady = B("share_ready"); shareEnabled = B("share_enabled"); nativeSMB = B("native_smb"); nativeAccount = S("native_account"); shareProblem = S("share_problem");
        UpdateShare();
    }
}
