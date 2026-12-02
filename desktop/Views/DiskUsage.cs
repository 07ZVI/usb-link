using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.LogicalTree;
using Avalonia.Media;
using Avalonia.Media.Transformation;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Suhang.Desktop.DiskUsage;

namespace Suhang.Desktop;

/// The disk space analyzer: pick a drive or folder, watch the treemap/sunburst fill while it is read, then zoom, filter,
/// inspect by folder, category or concrete file extension (.mp4, .zip, .pak...), or deduplicate identical & similar photos.
internal sealed class DiskUsageView : IDisposable
{
    static readonly List<string> RecentPaths = new();
    static void RememberRecent(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        var norm = System.IO.Path.GetFullPath(path);
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        RecentPaths.RemoveAll(p => string.Equals(p, norm, cmp));
        RecentPaths.Insert(0, norm);
        if (RecentPaths.Count > 5) RecentPaths.RemoveRange(5, RecentPaths.Count - 5);
    }

    public Control View { get; }
    readonly Window owner;
    readonly string? autoRoot;
    readonly Grid root = new(), homePage = new(), workPage = new();
    readonly TreemapView map = new() { IsVisible = false };
    readonly SunburstView sun = new();
    readonly DiskListView list = new() { IsVisible = false };
    readonly DuplicateImagesView dups = new() { IsVisible = false };
    readonly StackPanel inspector = new() { Spacing = 14 }, crumbs = new() { Orientation = Orientation.Horizontal, Spacing = 2 }, drives = new();
    readonly WrapPanel recentStrip = new() { Orientation = Orientation.Horizontal, ItemSpacing = 8, LineSpacing = 8 };
    Control recentBlock = null!;
    readonly Dictionary<string, Border> inspectorItemRows = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, (int Width, int Height)> imageDimensions = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    string? chartHoveredPath;
    readonly TextBox search = new() { Watermark = "篩選：*.mp4  >100MB  older:90d（按 / 搜尋）" };
    readonly List<(string Token, Border Pill, TextBlock Text)> quickFilterChips = new();
    readonly TextBlock hint = Label("", Scale.Secondary, key: "Muted"), statFiles = Label("", Scale.Secondary, key: "Muted"), statSize = Label("", Scale.Secondary, key: "Muted"),
        statTime = Label("", Scale.Secondary, key: "Muted"), statPath = Label("", Scale.Secondary, key: "Subtle"), statFree = Label("", Scale.Secondary, key: "Muted");
    readonly Border freeFill = new() { CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Left, Height = 6 };
    readonly Border progressFill = new() { Height = 3, HorizontalAlignment = HorizontalAlignment.Left, Width = 0, Opacity = 0 };
    readonly Border progressTrack = new() { Height = 3 };
    readonly Border tip = new() { Opacity = 0, IsHitTestVisible = false, CornerRadius = new CornerRadius(12), Padding = new Thickness(12, 10), BorderThickness = new Thickness(1), MinWidth = 210, MaxWidth = 310 };
    readonly Canvas overlay = new() { IsHitTestVisible = false };
    readonly Border emptyMap = new() { IsVisible = false, IsHitTestVisible = false };
    readonly Notice problem = new();
    readonly Button homeBtn, back, forward, up, rescan;
    readonly Slider detail = new() { Minimum = 1, Maximum = 5, Value = 3, Width = 88, TickFrequency = 1, IsSnapToTickEnabled = true, VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock detailValueLabel = Label("5 層", Scale.Caption, FontWeight.SemiBold, "Muted");
    readonly Border inspectorHost = new();
    Control detailBox = null!, listModeBox = null!, colorGroup = null!, colors = null!, ringColors = null!, filterCluster = null!;
    readonly HashSet<FileCategory> categories = new();
    readonly HashSet<string> selectedExtensions = new(StringComparer.OrdinalIgnoreCase);
    bool inspectorByExtension, pendingDuplicateMode;
    ExtensionStat? focusedExtension;

    /// One step of history is a whole screen — folder, view mode, list scope and selection — so 上一個位置 brings back
    /// exactly what was on screen before, not merely a folder.
    sealed record Place(string Path, Mode Mode, DiskListView.Scope ListScope, string? Selected, string Query, string[] Extensions);
    readonly List<Place> backStack = new(), forwardStack = new();
    bool restoring;
    Place Here() => new(viewPath, mode, listScope, selected?.FullPath, search.Text ?? "", selectedExtensions.ToArray());
    void Remember() { if (restoring || view == null) return; backStack.Add(Here()); forwardStack.Clear(); }
    static readonly (double MinArea, int Depth)[] Detail = [(1600, 4), (900, 6), (420, 9), (220, 12), (120, 16)];
    static readonly (int Rings, double MinDegrees)[] RingDetail = [(3, 1.6), (4, 1.1), (5, .8), (6, .55), (7, .4)];
    internal enum Mode { Treemap, Sunburst, List, DuplicateImages }
    Mode mode = Mode.Sunburst;
    DiskListView.Scope listScope = DiskListView.Scope.Children;
    Action<int> setMode = _ => { }, setListMode = _ => { };
    const string TreemapIcon = "M4 4.5h16v15H4z M11 4.5v15 M11 12h9 M15.5 12v7.5",
        SunburstIcon = "M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18z M12 8a4 4 0 1 1 0 8a4 4 0 1 1 0-8z M12 3v5 M19.8 16.5l-4.3-2.5 M4.2 16.5l4.3-2.5",
        ListIcon = "M9 6.5h11 M9 12h11 M9 17.5h11 M4.5 6.5h.5 M4.5 12h.5 M4.5 17.5h.5";

    DiskScanner? scanner; DiskTree? tree; CancellationTokenSource? cts;
    DiskNode? top, view; DiskNode? selected;
    string scanRoot = "", viewPath = "";
    DriveSpace? space;
    DiskFilter? filter; string filterError = "";
    DispatcherTimer? snapshotTimer, searchTimer;
    ScanProgress last = new(ScanPhase.Completed, 0, 0, 0, 0, "", TimeSpan.Zero, null);
    bool scanning, disposed, activated;
    int session;

    public DiskUsageView(Window owner, string? autoRoot = null)
    {
        this.owner = owner; this.autoRoot = autoRoot;
        homeBtn = IconButton(Icons.Drive, "切換磁碟或掃描目錄", ReturnToHome);
        back = IconButton(BackIcon, "上一個位置（Alt+←）", () => Step(backStack, forwardStack));
        forward = IconButton(Icons.Chevron, "下一個位置（Alt+→）", () => Step(forwardStack, backStack));
        up = IconButton(Icons.Up, "上一層資料夾（Alt+↑）", () => { if (view?.Parent is { } p) Go(p); });
        rescan = Action("重新掃描", () =>
        {
            if (mode == Mode.DuplicateImages && (view?.FullPath ?? scanRoot) is { Length: > 0 } dp) dups.ScanFolder(dp, forceRescan: true);
            else if (scanRoot != "") StartScan(scanRoot);
        }, Icons.Retry);

        BuildHome();
        BuildWork();
        root.Children.Add(homePage); root.Children.Add(workPage);
        workPage.IsVisible = false;
        View = root;

        map.SelectionChanged += n => { selected = n; if (n != null) focusedExtension = null; RenderInspector(); };
        map.Opened += n => Go(n);
        map.CollectToggled += ToggleCollect;
        map.DetailStepped += StepDetail;
        map.HoverChanged += (n, pt) => { SyncInspectorHover(n); ShowTip(n, pt); };
        map.MenuRequested += ShowMenu;

        sun.SelectionChanged += n => { selected = n; if (n != null) focusedExtension = null; RenderInspector(); };
        sun.Opened += n => Go(n);
        sun.CollectToggled += ToggleCollect;
        sun.DetailStepped += StepDetail;
        var ringKey = "";
        sun.LaidOut += () => { var k = (view?.FullPath ?? "") + "|" + sun.CellCount; if (mode == Mode.Sunburst && selected == null && !inspectorByExtension && k != ringKey) { ringKey = k; RenderInspector(); } };
        sun.HoverChanged += (n, pt) => { SyncInspectorHover(n); ShowTip(n, pt); };
        sun.MenuRequested += ShowMenu;

        list.SelectionChanged += n => { selected = n; if (n != null) focusedExtension = null; RenderInspector(); };
        list.Opened += n => Go(n);
        list.CollectToggled += ToggleCollect;
        list.MenuRequested += ShowMenu;
        list.ExtensionSelected += ext => { focusedExtension = ext; if (ext != null) selected = null; RenderInspector(); };
        list.ExtensionFilterToggled += ToggleExtensionFilter;
        list.ExtensionDrillDown += DrillDownExtension;

        dups.FocusChanged += _ => { if (mode == Mode.DuplicateImages) { RenderInspector(); UpdateSummary(); } };
        dups.RevealRequested += path => Report(FileActions.Reveal(path, scanRoot), "");
        dups.AddToCollectorRequested += AddPathsToCollector;
        dups.RecycleCheckedRequested += RecycleDuplicateEntries;

        search.TextChanged += (_, _) =>
        {
            SyncQuickFilterChips();
            searchTimer?.Stop();
            searchTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
            searchTimer.Tick += (_, _) => { searchTimer!.Stop(); ApplyFilter(); };
            searchTimer.Start();
        };
        detail.PropertyChanged += (_, e) =>
        {
            if (e.Property == RangeBase.ValueProperty)
            {
                UpdateDetailLabel();
                Render(true);
            }
        };
        workPage.AddHandler(InputElement.PointerPressedEvent, (_, e) => {
            var p = e.GetCurrentPoint(workPage).Properties;
            if (p.IsXButton1Pressed) { Step(backStack, forwardStack); e.Handled = true; }
            else if (p.IsXButton2Pressed) { Step(forwardStack, backStack); e.Handled = true; }
        }, Avalonia.Interactivity.RoutingStrategies.Tunnel);
        workPage.KeyDown += (_, e) => {
            if (e.Source is Control input && (input is TextBox || input.GetLogicalAncestors().OfType<TextBox>().Any()))
            {
                if (e.Key == Key.Escape) { workPage.Focus(); e.Handled = true; }
                return;
            }
            var ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control) || (OperatingSystem.IsMacOS() && e.KeyModifiers.HasFlag(KeyModifiers.Meta));
            if (ctrl && e.Key == Key.F || e.Key == Key.OemQuestion && e.KeyModifiers == KeyModifiers.None)
            {
                if (filterCluster.IsVisible) { search.Focus(); search.SelectAll(); e.Handled = true; }
                return;
            }
            if (e.KeyModifiers == KeyModifiers.None)
            {
                if (e.Key == Key.D1) { SetMode(Mode.Treemap); e.Handled = true; return; }
                if (e.Key == Key.D2) { SetMode(Mode.Sunburst); e.Handled = true; return; }
                if (e.Key == Key.D3) { SetMode(Mode.List); e.Handled = true; return; }
                if (e.Key == Key.D4) { SetMode(Mode.DuplicateImages); e.Handled = true; return; }
                if (e.Key == Key.Enter && selected is { Kind: NodeKind.Directory } dir) { Go(dir); e.Handled = true; return; }
            }
            if (e.Key == Key.Back || e.KeyModifiers == KeyModifiers.Alt && e.Key == Key.Up) { if (view?.Parent is { } p) Go(p); e.Handled = true; }
            else if (e.KeyModifiers == KeyModifiers.Alt && e.Key == Key.Left) { Step(backStack, forwardStack); e.Handled = true; }
            else if (e.KeyModifiers == KeyModifiers.Alt && e.Key == Key.Right) { Step(forwardStack, backStack); e.Handled = true; }
            else if (e.Key == Key.Delete && e.KeyModifiers == KeyModifiers.Control && selected is { } c) { ToggleCollect(c); e.Handled = true; }
            else if (e.Key == Key.Delete && selected is { } n) { AskDelete(n); e.Handled = true; }
            else if (e.Key == Key.Escape && (reviewing || selected != null || focusedExtension != null))
            {
                reviewing = false;
                focusedExtension = null;
                if (mode == Mode.List && listScope == DiskListView.Scope.Extensions) list.SelectExtension(null);
                Active(null);
                RenderInspector();
                e.Handled = true;
            }
        };
        root.SizeChanged += (_, e) => inspectorHost.IsVisible = e.NewSize.Width >= 880;
    }

    async Task PickAndScanAsync(string title, bool duplicateMode = false)
    {
        try
        {
            var picked = await owner.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = title, AllowMultiple = false });
            if (picked.Count > 0 && picked[0].TryGetLocalPath() is { Length: > 0 } path)
                StartScan(path, startInDuplicateMode: duplicateMode);
        }
        catch (Exception ex) { problem.Show("Warn", "無法開啟資料夾選擇器：" + ex.Message); }
    }

    internal async void PromptOrEnterDuplicateImages()
    {
        if (workPage.IsVisible && (view?.FullPath ?? scanRoot) is { Length: > 0 })
        {
            SetMode(Mode.DuplicateImages);
            return;
        }
        await PickAndScanAsync("選擇要掃描重複圖片的資料夾", duplicateMode: true);
    }

    internal void OpenDuplicateImagesFor(DiskNode? folder = null)
    {
        if (folder is { Kind: NodeKind.Directory } && !ReferenceEquals(folder, view))
            Go(folder);
        SetMode(Mode.DuplicateImages);
    }

    void ToggleExtensionFilter(ExtensionStat stat)
    {
        if (!stat.Filterable) return;
        if (!selectedExtensions.Remove(stat.FilterToken)) selectedExtensions.Add(stat.FilterToken);
        list.ActiveExtensions = selectedExtensions;
        ApplyFilter();
    }

    void DrillDownExtension(ExtensionStat stat)
    {
        if (!stat.Filterable) return;
        Remember();
        selectedExtensions.Clear();
        selectedExtensions.Add(stat.FilterToken);
        list.ActiveExtensions = selectedExtensions;
        focusedExtension = null;
        if (mode != Mode.List)
        {
            mode = Mode.List; setMode((int)Mode.List);
            SyncModeVisibility();
        }
        listScope = DiskListView.Scope.LargestFiles;
        setListMode((int)listScope);
        ApplyFilter();
        Render(false);
    }

    void StepDetail(int delta)
    {
        var next = Math.Clamp(Math.Round(detail.Value) + delta, detail.Minimum, detail.Maximum);
        if (Math.Abs(next - detail.Value) > .01) detail.Value = next;
    }

    void UpdateDetailLabel()
    {
        var step = Math.Clamp((int)Math.Round(detail.Value) - 1, 0, 4);
        detailValueLabel.Text = mode == Mode.Sunburst ? $"{RingDetail[step].Rings} 層" : $"{Detail[step].Depth} 層";
    }

    void ReturnToHome()
    {
        cts?.Cancel(); dups.CancelScan(); snapshotTimer?.Stop(); scanning = false; progressFill.Opacity = 0;
        tip.Opacity = 0;
        workPage.IsVisible = false;
        RefreshDrives();
        RefreshRecentStrip();
        homePage.IsVisible = true;
    }

    // ---------- lifecycle ----------

    public void Activate()
    {
        if (disposed || activated) return;
        activated = true; RefreshDrives(); RefreshRecentStrip();
        if (autoRoot != null) StartScan(autoRoot);
    }

    public void Dispose()
    {
        disposed = true; session++;
        cts?.Cancel(); dups.CancelScan(); snapshotTimer?.Stop(); searchTimer?.Stop();
    }

    // ---------- home: choose what to analyze ----------

    const string BackIcon = "M14.5 6l-6 6l6 6", Disk = Icons.Laptop;
    void BuildHome()
    {
        var title = Label("要分析哪裡的空間？", Scale.LargeTitle, FontWeight.Bold);
        var sub = Hint("用環狀圖、方塊圖、副檔名排行或圖片去重找出空間佔用。全程本機掃描，不會上傳任何內容，刪除一律移至資源回收筒。");
        sub.MaxWidth = 620; sub.HorizontalAlignment = HorizontalAlignment.Left;

        var pickFolderBtn = Action("選擇資料夾分析…", async () => await PickAndScanAsync("選擇要分析的資料夾"), Icons.Folder, primary: true);

        var dedupLaunchBtn = Action("掃描重複圖片…", async () => await PickAndScanAsync("選擇要清理重複圖片的資料夾", duplicateMode: true), Icons.DuplicateImages);

        var heroHead = Columns("*,Auto", Column(6, title, sub), Row(8, dedupLaunchBtn, pickFolderBtn));
        heroHead.ColumnSpacing = 16;
        foreach (var c in heroHead.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var wrap = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 16, LineSpacing = 16 };
        drives.Children.Add(wrap);

        var presets = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 8, LineSpacing = 8 };
        foreach (var (name, icon, path, dupDefault) in new (string, string, string, bool)[]
        {
            ("使用者目錄", Icons.Folder, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), false),
            ("下載資料夾", Icons.Inbox, System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), false),
            ("圖片資料夾", Icons.Image, Environment.GetFolderPath(Environment.SpecialFolder.MyPictures), false),
            ("桌面", Icons.Laptop, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), false),
            ("暫存目錄", Icons.Clock, System.IO.Path.GetTempPath().TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar), false),
        })
        {
            if (string.IsNullOrEmpty(path) || !Directory.Exists(path)) continue;
            var target = path; var goDup = dupDefault;
            var btn = Action(name, () => StartScan(target, startInDuplicateMode: goDup), icon);
            ToolTip.SetTip(btn, target);
            presets.Children.Add(btn);
        }
        var quickBlock = presets.Children.Count > 0
            ? (Control)Column(8, Label("快速掃描常用位置", Scale.Caption, FontWeight.SemiBold, "Subtle"), presets)
            : Gap();

        recentBlock = Column(8, Label("最近分析過的位置", Scale.Caption, FontWeight.SemiBold, "Subtle"), recentStrip);
        recentBlock.IsVisible = false;

        var trust = Row(8, Icons.Make(Icons.Shield, 14, "Subtle"), Label("只在本機執行，不連線；刪除一律移到資源回收筒，隨時可還原。", Scale.Secondary, key: "Subtle"));
        var column = Column(20, heroHead, recentBlock, quickBlock, Column(10, Label("本機與外接磁碟", Scale.Caption, FontWeight.SemiBold, "Subtle"), drives), trust);
        column.Margin = new Thickness(32, 24, 32, 24); column.MaxWidth = 1020; column.HorizontalAlignment = HorizontalAlignment.Left;
        homePage.Children.Add(new ScrollViewer { Content = column, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
    }

    void RefreshRecentStrip()
    {
        recentStrip.Children.Clear();
        foreach (var p in RecentPaths.Where(Directory.Exists).Take(5))
        {
            var path = p;
            var folderName = System.IO.Path.GetFileName(path.TrimEnd('\\', '/'));
            if (string.IsNullOrEmpty(folderName)) folderName = path;
            var chip = Action(folderName, () => StartScan(path), Icons.Clock);
            ToolTip.SetTip(chip, path);
            recentStrip.Children.Add(chip);
        }
        recentBlock.IsVisible = recentStrip.Children.Count > 0;
    }

    static bool IsUserFacingDrive(DriveSpace d)
    {
        if (!d.Ready || d.TotalBytes <= 0) return false;
        if (OperatingSystem.IsWindows()) return true;
        var p = d.Name;
        return !p.StartsWith("/System/Volumes/", StringComparison.Ordinal)
            && !p.StartsWith("/private/", StringComparison.Ordinal)
            && !p.StartsWith("/dev", StringComparison.Ordinal)
            && !p.StartsWith("/proc", StringComparison.Ordinal)
            && !p.StartsWith("/sys", StringComparison.Ordinal)
            && !p.StartsWith("/run", StringComparison.Ordinal);
    }

    void RefreshDrives()
    {
        var wrap = (WrapPanel)drives.Children[0]; wrap.Children.Clear();
        var index = 0;
        foreach (var d in DriveCatalog.List().Where(IsUserFacingDrive)) wrap.Children.Add(DriveCard(d, index++));
        wrap.Children.Add(PickCard(index++));
        wrap.Children.Add(DuplicateCard(index));
    }

    Control Lift(Button card, int index)
    {
        card.RenderTransform = TransformOperations.Parse("translateY(0px)");
        card.Transitions = [new TransformOperationsTransition { Property = Visual.RenderTransformProperty, Duration = TimeSpan.FromMilliseconds(200), Easing = new CubicEaseOut() }];
        card.PointerEntered += (_, _) =>
        {
            card.RenderTransform = TransformOperations.Parse("translateY(-3px)");
            card.Res(Button.BorderBrushProperty, "Accent");
        };
        card.PointerExited += (_, _) =>
        {
            card.RenderTransform = TransformOperations.Parse("translateY(0px)");
            card.Res(Button.BorderBrushProperty, "Stroke");
        };
        return card;
    }

    Control DriveCard(DriveSpace d, int index)
    {
        var used = Math.Max(0, d.TotalBytes - d.FreeBytes); var fraction = Math.Clamp(used / (double)d.TotalBytes, 0, 1);
        var tone = fraction > .85 ? "Warn" : "Accent";
        var ring = new DonutChart(74, 9).Set([(tone, used, 1)], DiskText.Percent(used, d.TotalBytes), "已用");
        var name = string.IsNullOrWhiteSpace(d.Label) ? d.Name.TrimEnd('\\', '/') : d.Name.TrimEnd('\\', '/') + "  " + d.Label;
        var kind = (d.Removable ? "可移除磁碟" : d.Network ? "網路磁碟" : "本機磁碟") + (d.Format == "" ? "" : " · " + d.Format);
        var title = Columns("Auto,*", Icons.Make(d.Removable ? Icons.Usb : Disk, 16, "Accent"), Label(name, Scale.Section, FontWeight.SemiBold));
        title.ColumnSpacing = 8; foreach (var c in title.Children) c.VerticalAlignment = VerticalAlignment.Center;
        ToolTip.SetTip(title, name);

        var freePill = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5), HorizontalAlignment = HorizontalAlignment.Left,
            Child = Label("可用 " + DiskText.Size(d.FreeBytes), Scale.Caption, FontWeight.SemiBold, fraction > .85 ? "Warn" : "Ok")
        }.Res(Border.BackgroundProperty, fraction > .85 ? "WarnSoft" : "OkSoft");

        var facts = Column(4,
            title,
            Label(kind, Scale.Secondary, key: "Muted"),
            WithMargin(freePill, new Thickness(0, 3, 0, 1)),
            Meter(fraction, tone, 4),
            Label("共 " + DiskText.Size(d.TotalBytes) + " · 已用 " + DiskText.Size(used), Scale.Caption, key: "Subtle"));
        facts.VerticalAlignment = VerticalAlignment.Center;
        var body = Columns("Auto,*", ring, facts); body.ColumnSpacing = 16;
        var card = CardButton(body, 308);
        card.Click += (_, _) => StartScan(d.Name, d);
        return Lift(card, index);
    }

    Control PickCard(int index)
    {
        var inner = Column(5,
            IconTile.Make(Icons.Plus, "Accent", "AccentSoft", 34),
            Label("選擇任意資料夾…", Scale.Body, FontWeight.SemiBold, "Ink"),
            Label("視覺化分析空間佔用與副檔名排行", Scale.Caption, key: "Muted"));
        foreach (var c in inner.Children) c.HorizontalAlignment = HorizontalAlignment.Center;
        inner.VerticalAlignment = VerticalAlignment.Center;
        var card = CardButton(inner, 236); card.MinHeight = 132;
        card.Click += async (_, _) => await PickAndScanAsync("選擇要分析的資料夾");
        return Lift(card, index);
    }

    Control DuplicateCard(int index)
    {
        var inner = Column(5,
            IconTile.Make(Icons.DuplicateImages, "Ok", "OkSoft", 34),
            Label("圖片去重與相似比對…", Scale.Body, FontWeight.SemiBold, "Ink"),
            Label("找出重複或縮放轉檔照片，自動保留最高畫質", Scale.Caption, key: "Muted"));
        foreach (var c in inner.Children) c.HorizontalAlignment = HorizontalAlignment.Center;
        inner.VerticalAlignment = VerticalAlignment.Center;
        var card = CardButton(inner, 252); card.MinHeight = 132;
        card.Click += async (_, _) => await PickAndScanAsync("選擇要清理重複圖片的資料夾", duplicateMode: true);
        return Lift(card, index);
    }

    static Button CardButton(Control content, double width) => new Button {
        Content = content, Width = width, Padding = new Thickness(18), CornerRadius = new CornerRadius(Scale.CardRadius + 2), BorderThickness = new Thickness(1),
        Cursor = new Cursor(StandardCursorType.Hand),
        HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Top,
    }.Res(Button.BackgroundProperty, "Card").Res(Button.BorderBrushProperty, "Stroke");

    // ---------- work page ----------

    void BuildWork()
    {
        var navSep = new Border { Width = 1, Height = 16, Margin = new Thickness(2, 0) }.Res(Border.BackgroundProperty, "LineStrong");
        var nav = Row(2, homeBtn, navSep, back, forward, up);

        var copyCrumbBtn = IconButton(Icons.Copy, "複製目前資料夾完整路徑", async () =>
        {
            var targetPath = view?.FullPath ?? scanRoot;
            if (targetPath.Length > 0 && TopLevel.GetTopLevel(map)?.Clipboard is { } c)
            {
                await c.SetTextAsync(targetPath);
                problem.Show("Ok", "已複製目前資料夾路徑。");
            }
        });
        copyCrumbBtn.Width = copyCrumbBtn.Height = Scale.ControlHeight - 6;

        var crumbInner = Columns("Auto,*,Auto",
            WithMargin(Icons.Make(Icons.Folder, 14, "Accent"), new Thickness(6, 0, 2, 0)),
            crumbs,
            copyCrumbBtn);
        foreach (var c in crumbInner.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var crumbBox = new Border
        {
            Child = crumbInner, CornerRadius = new CornerRadius(Scale.PillRadius), BorderThickness = new Thickness(1),
            Padding = new Thickness(4, 2, 3, 2), MinWidth = 150, ClipToBounds = true, Height = Scale.ControlHeight
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        crumbs.VerticalAlignment = VerticalAlignment.Center;

        var clear = IconButton(Icons.Close, "清除所有篩選", () =>
        {
            search.Text = "";
            categories.Clear();
            selectedExtensions.Clear();
            list.ActiveExtensions = selectedExtensions;
            ApplyFilter();
        });
        clear.Width = clear.Height = Scale.ControlHeight - 6;
        search.MinHeight = 0; search.BorderThickness = new Thickness(0); search.Background = Brushes.Transparent; search.Padding = new Thickness(Scale.Snug, 0); search.VerticalContentAlignment = VerticalAlignment.Center;
        var searchBox = new Border { Child = Columns("Auto,*,Auto", Icons.Make(Icons.Search, Scale.IconInline, "Subtle"), search, clear), CornerRadius = new CornerRadius(Scale.PillRadius), BorderThickness = new Thickness(1), Padding = new Thickness(12, 0, 2, 0), Height = Scale.ControlHeight, Width = 272 }
            .Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        foreach (var c in ((Grid)searchBox.Child!).Children) c.VerticalAlignment = VerticalAlignment.Center;

        var quickChips = Row(5);
        foreach (var (label, token, tipText) in new[]
        {
            (">100MB", ">100MB", "只突顯大於 100 MB 的大型檔案"),
            (">1GB", ">1GB", "只突顯超過 1 GB 的巨型檔案"),
            ("90天未改", "older:90d", "只突顯超過 90 天未修改的冷資料"),
        })
        {
            var tok = token;
            var txt = Label(label, Scale.Caption, FontWeight.Medium, "Muted");
            var pill = new Border
            {
                Child = txt, Height = 26, Padding = new Thickness(9, 0), CornerRadius = new CornerRadius(13),
                BorderThickness = new Thickness(1), Cursor = new Cursor(StandardCursorType.Hand), VerticalAlignment = VerticalAlignment.Center
            }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
            txt.VerticalAlignment = VerticalAlignment.Center;
            ToolTip.SetTip(pill, tipText);
            pill.PointerPressed += (_, e) =>
            {
                if (!e.GetCurrentPoint(pill).Properties.IsLeftButtonPressed) return;
                var cur = (search.Text ?? "").Trim();
                search.Text = string.Equals(cur, tok, StringComparison.OrdinalIgnoreCase) ? "" : tok;
                e.Handled = true;
            };
            quickFilterChips.Add((tok, pill, txt));
            quickChips.Children.Add(pill);
        }

        filterCluster = Row(8, quickChips, searchBox);
        var top = Columns("Auto,*,Auto,Auto", nav, crumbBox, filterCluster, rescan);
        top.ColumnSpacing = 10;
        foreach (var c in top.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var views = Segmented(
            [("方塊", TreemapIcon), ("環狀", SunburstIcon), ("清單", ListIcon), ("圖片去重", Icons.DuplicateImages)],
            74, 1, i => SetMode((Mode)i), out setMode, "顯示方式");
        Action<int> setColors = _ => { }, setRingColors = _ => { };
        void Colorize(int i) { map.ColorByAge = sun.ColorByAge = list.ColorByAge = i == 1; setColors(i); setRingColors(i); RenderInspector(); }
        colors = Segmented([("類型", null), ("修改時間", null)], 68, 0, Colorize, out setColors, "著色方式");
        colors.IsVisible = false;
        ringColors = Segmented([("資料夾", null), ("修改時間", null)], 68, 0, Colorize, out setRingColors, "環狀著色方式");
        listModeBox = Segmented([("資料夾內容", null), ("最大檔案", null), ("副檔名排行", null)], 84, 0, i =>
        {
            Remember();
            listScope = (DiskListView.Scope)i;
            if (listScope != DiskListView.Scope.Extensions) focusedExtension = null;
            Render(false);
        }, out setListMode, "清單內容");
        listModeBox.IsVisible = false;
        UpdateDetailLabel();
        detailValueLabel.MinWidth = 30;
        detailBox = Row(6, Label("細節", Scale.Secondary, key: "Muted"), detail, detailValueLabel);
        ToolTip.SetTip(detailBox, "調整圖表顯示層數（在圖表上按住 Ctrl + 滾輪亦可快速縮放細節）");
        colorGroup = Row(8, Label("著色", Scale.Secondary, key: "Muted"), colors, ringColors);
        var right = Row(12, listModeBox, colorGroup, detailBox);
        var second = Columns("Auto,*,Auto", views, WithMargin(hint, new Thickness(12, 0, 10, 0)), right);
        foreach (var c in second.Children) c.VerticalAlignment = VerticalAlignment.Center;
        var toolbar = Column(10, top, second);

        progressTrack.Child = progressFill; progressFill.Res(Border.BackgroundProperty, "Accent");
        progressFill.Transitions = [new DoubleTransition { Property = Layoutable.WidthProperty, Duration = TimeSpan.FromMilliseconds(260) },
            new DoubleTransition { Property = Visual.OpacityProperty, Duration = TimeSpan.FromMilliseconds(400) }];
        progressTrack.SizeChanged += (_, _) => ApplyProgress();

        emptyMap.Child = EmptyState.Make(Icons.Folder, "這個位置沒有檔案", "已讀取的資料夾是空的，或內容無法存取。");
        emptyMap.VerticalAlignment = VerticalAlignment.Center; emptyMap.HorizontalAlignment = HorizontalAlignment.Center;
        tip.Res(Border.BackgroundProperty, "Surface").Res(Border.BorderBrushProperty, "StrokeStrong");
        tip.BoxShadow = BoxShadows.Parse("0 6 20 0 #28000000");
        tip.Transitions = [new DoubleTransition { Property = Visual.OpacityProperty, Duration = TimeSpan.FromMilliseconds(100) }];
        overlay.Children.Add(tip);
        var ground = new Border
        {
            CornerRadius = new CornerRadius(Scale.CardRadius), BorderThickness = new Thickness(1), ClipToBounds = true,
            Child = new Grid { Children = { map, sun, list, dups, emptyMap, overlay } }
        }.Res(Border.BackgroundProperty, "MapBg").Res(Border.BorderBrushProperty, "Stroke");
        ground.PointerExited += (_, _) => { tip.Opacity = 0; SyncInspectorHover(null); };

        inspector.Margin = new Thickness(0, 0, 12, 0);
        inspectorHost.Child = new ScrollViewer { Content = inspector, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        inspectorHost.Width = 336; inspectorHost.Padding = new Thickness(16, 14, 8, 12); inspectorHost.BorderThickness = new Thickness(1); inspectorHost.CornerRadius = new CornerRadius(Scale.CardRadius);
        inspectorHost.Res(Border.BackgroundProperty, "Card").Res(Border.BorderBrushProperty, "Stroke");

        var body = Columns("*,12,Auto", ground, Gap(), inspectorHost);
        statPath.MaxWidth = 460; statPath.HorizontalAlignment = HorizontalAlignment.Right;
        var track = new Border { Width = 120, Height = 6, CornerRadius = new CornerRadius(3), Child = freeFill, ClipToBounds = true }.Res(Border.BackgroundProperty, "IdleSoft");
        freeFill.Res(Border.BackgroundProperty, "Accent");
        freeFill.Transitions = [new DoubleTransition { Property = Layoutable.WidthProperty, Duration = TimeSpan.FromMilliseconds(500), Easing = new CubicEaseOut() }];
        var status = Columns("Auto,Auto,Auto,*,Auto,Auto", statFiles, statSize, statTime, statPath, statFree, track);
        status.ColumnSpacing = 18;
        foreach (var c in status.Children) c.VerticalAlignment = VerticalAlignment.Center;
        hint.TextWrapping = TextWrapping.NoWrap;
        hint.TextTrimming = TextTrimming.CharacterEllipsis;

        collectorText.VerticalAlignment = VerticalAlignment.Center;
        var review = Action("檢視並清理", () => { reviewing = true; RenderInspector(); }, Icons.Trash, primary: true);
        var empty = Action("清空", () => { collector.Clear(); reviewing = false; SyncCollector(); RenderInspector(); });
        collectorBar.Child = Columns("Auto,*,Auto,Auto",
            IconTile.Make(Icons.Trash, "Error", "Surface", 28),
            WithMargin(collectorText, new Thickness(10, 0, 0, 0)),
            empty,
            WithMargin(review, new Thickness(8, 0, 0, 0)));
        foreach (var c in ((Grid)collectorBar.Child).Children) c.VerticalAlignment = VerticalAlignment.Center;
        collectorBar.Padding = new Thickness(12, 6, 8, 6);
        collectorBar.CornerRadius = new CornerRadius(Scale.CardRadius);
        collectorBar.BorderThickness = new Thickness(1);
        collectorBar.Res(Border.BackgroundProperty, "ErrorSoft").Res(Border.BorderBrushProperty, "Stroke");
        collectorBar.IsVisible = false;

        var page = Rows("Auto,Auto,*,Auto,Auto,Auto", toolbar, WithMargin(progressTrack, new Thickness(0, 8, 0, 0)), body, WithMargin(problem, new Thickness(0, 8, 0, 0)), WithMargin(collectorBar, new Thickness(0, 8, 0, 0)), WithMargin(status, new Thickness(2, 10, 2, 0)));
        page.Margin = new Thickness(0, 4, 0, 0);
        workPage.Children.Add(page);
    }

    void SyncQuickFilterChips()
    {
        var cur = (search.Text ?? "").Trim();
        foreach (var (tok, pill, txt) in quickFilterChips)
        {
            var on = string.Equals(cur, tok, StringComparison.OrdinalIgnoreCase);
            pill.Res(Border.BackgroundProperty, on ? "PrimaryFill" : "Field");
            pill.Res(Border.BorderBrushProperty, on ? "Transparent" : "Stroke");
            txt.Res(TextBlock.ForegroundProperty, on ? "PrimaryInk" : "Muted");
            txt.FontWeight = on ? FontWeight.SemiBold : FontWeight.Medium;
        }
    }

    /// Crisp, immediate segmented control with theme-bound pill cells that flex gracefully for longer labels.
    static Control Segmented((string Text, string? Icon)[] options, double minWidth, int initial, Action<int> changed, out Action<int> set, string name, double height = 24)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        var pills = new List<Border>();
        var labels = new List<TextBlock>();
        var icons = new List<Control?>();
        var active = initial;

        void Move(int index)
        {
            active = index;
            for (var k = 0; k < pills.Count; k++)
            {
                var on = k == index;
                var ink = on ? "PrimaryInk" : "Muted";
                pills[k].Res(Border.BackgroundProperty, on ? "PrimaryFill" : "Transparent");
                labels[k].FontWeight = on ? FontWeight.SemiBold : FontWeight.Medium;
                labels[k].Res(TextBlock.ForegroundProperty, ink);
                if (icons[k] is { } ic)
                    foreach (var p in ic.GetVisualDescendants().OfType<Shape>())
                        p.Res(Shape.StrokeProperty, ink);
            }
        }

        for (var i = 0; i < options.Length; i++)
        {
            var index = i; var (text, icon) = options[i];
            var label = Label(text, height < 24 ? Scale.Caption : Scale.Secondary, FontWeight.Medium, "Muted");
            label.VerticalAlignment = VerticalAlignment.Center;
            labels.Add(label);
            var glyph = icon is null ? null : Icons.Make(icon, 14, "Muted");
            icons.Add(glyph);
            var inner = glyph is null ? (Control)label : Row(5, glyph, label);
            inner.HorizontalAlignment = HorizontalAlignment.Center;
            inner.VerticalAlignment = VerticalAlignment.Center;
            var cell = new Border
            {
                Child = inner, MinWidth = minWidth, Height = height,
                Padding = new Thickness(icon is null ? 8 : 10, 0),
                CornerRadius = new CornerRadius(height / 2),
                Cursor = new Cursor(StandardCursorType.Hand)
            }.Res(Border.BackgroundProperty, "Transparent");
            Avalonia.Automation.AutomationProperties.SetName(cell, name + "：" + text);
            cell.PointerEntered += (_, _) => { if (index != active) cell.Res(Border.BackgroundProperty, "HoverTint"); };
            cell.PointerExited += (_, _) => { if (index != active) cell.Res(Border.BackgroundProperty, "Transparent"); };
            cell.PointerPressed += (_, e) => { if (e.GetCurrentPoint(cell).Properties.IsLeftButtonPressed) { Move(index); changed(index); e.Handled = true; } };
            pills.Add(cell);
            row.Children.Add(cell);
        }

        row.AttachedToVisualTree += (_, _) => Move(active);
        Move(initial);
        set = Move;
        return new Border
        {
            Child = row, Padding = new Thickness(2), CornerRadius = new CornerRadius(height / 2 + 2),
            BorderThickness = new Thickness(1), HorizontalAlignment = HorizontalAlignment.Left
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
    }

    void SyncModeVisibility()
    {
        var isDup = mode == Mode.DuplicateImages;
        var isList = mode == Mode.List;
        map.IsVisible = mode == Mode.Treemap;
        sun.IsVisible = mode == Mode.Sunburst;
        list.IsVisible = isList;
        dups.IsVisible = isDup;

        filterCluster.IsVisible = !isDup;
        detailBox.IsVisible = mode is Mode.Treemap or Mode.Sunburst;
        listModeBox.IsVisible = isList;
        colorGroup.IsVisible = !isDup && (!isList || listScope != DiskListView.Scope.Extensions);
        colors.IsVisible = mode == Mode.Treemap || (isList && listScope != DiskListView.Scope.Extensions);
        ringColors.IsVisible = mode == Mode.Sunburst;
    }

    internal void SetMode(Mode next)
    {
        if (next == mode) return;
        Remember();
        mode = next; setMode((int)next); tip.Opacity = 0;
        if (mode != Mode.List) focusedExtension = null;
        SyncModeVisibility();
        UpdateDetailLabel();
        Render(true);
        if (mode != Mode.DuplicateImages) Active(selected);
    }

    void Active(DiskNode? node)
    {
        switch (mode)
        {
            case Mode.Sunburst: sun.Select(node); break;
            case Mode.List: list.Select(node); break;
            case Mode.Treemap: map.Select(node); break;
            default: selected = node; break;
        }
    }
    Control ActiveView => mode switch { Mode.Sunburst => sun, Mode.List => list, Mode.DuplicateImages => dups, _ => map };

    // ---------- scanning ----------

    internal void StartScan(string path, DriveSpace? known = null, bool startInDuplicateMode = false)
    {
        if (disposed) return;
        problem.Hide();
        DiskScanner next;
        try { next = new DiskScanner(path); }
        catch (Exception ex) { problem.Show("Error", ex is ArgumentException ? "找不到這個資料夾。" : ex.Message); return; }
        RememberRecent(path);
        cts?.Cancel(); dups.CancelScan(); snapshotTimer?.Stop(); session++;
        var mine = session; var source = cts = new CancellationTokenSource();
        scanner = next; scanRoot = path; space = known ?? DriveCatalog.Find(path); tree = null; top = view = selected = null; viewPath = path;
        focusedExtension = null;
        pendingDuplicateMode = startInDuplicateMode;
        if (startInDuplicateMode)
        {
            mode = Mode.DuplicateImages;
            setMode((int)Mode.DuplicateImages);
            SyncModeVisibility();
        }
        else if (mode == Mode.DuplicateImages)
        {
            mode = Mode.Sunburst;
            setMode((int)Mode.Sunburst);
            SyncModeVisibility();
        }
        collector.Clear(); reviewing = false; SyncCollector();
        backStack.Clear(); forwardStack.Clear(); categories.Clear(); selectedExtensions.Clear(); list.ActiveExtensions = selectedExtensions;
        search.Text = ""; filter = null; filterError = ""; map.Dimmed = sun.Dimmed = list.Dimmed = null; list.Filter = null;
        homePage.IsVisible = false; workPage.IsVisible = true; scanning = true; last = last with { Files = 0, Bytes = 0, Elapsed = TimeSpan.Zero };
        progressFill.Opacity = 1; ApplyProgress(); UpdateChrome(); UpdateStatus();
        if (mode == Mode.DuplicateImages) dups.ScanFolder(path, forceRescan: true);
        workPage.Focus();
        snapshotTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        snapshotTimer.Tick += (_, _) => { if (session == mine && scanning) ApplySnapshot(next.CaptureSnapshot()); };
        snapshotTimer.Start();
        _ = RunScan(next, mine, source.Token);
    }

    async Task RunScan(DiskScanner next, int mine, CancellationToken token)
    {
        var progress = new Progress<ScanProgress>(p => { if (session == mine) { last = p; UpdateStatus(); ApplyProgress(); } });
        try
        {
            var result = await next.ScanAsync(progress, token);
            if (session != mine) return;
            tree = result; top = result.Root; scanning = false; snapshotTimer?.Stop();
            view = Resolve(top, viewPath) ?? top; viewPath = view.FullPath;
            selected = selected == null ? null : Resolve(top, selected.FullPath);
            if (mode != Mode.DuplicateImages) Active(selected);
            last = last with { Phase = ScanPhase.Completed, Files = top.FileCount, Bytes = top.Size, Fraction = 1 };
            progressFill.Opacity = 0; ApplyProgress(); Render(true); UpdateStatus();
            if (pendingDuplicateMode) { pendingDuplicateMode = false; if (mode != Mode.DuplicateImages) dups.ScanFolder(view.FullPath); }
        }
        catch (OperationCanceledException) { if (session == mine) { scanning = false; snapshotTimer?.Stop(); progressFill.Opacity = 0; UpdateChrome(); } }
        catch (Exception ex)
        {
            if (session != mine) return;
            scanning = false; snapshotTimer?.Stop(); progressFill.Opacity = 0; problem.Show("Error", "掃描沒有完成：" + ex.Message); UpdateChrome();
        }
    }

    void ApplySnapshot(ScanSnapshot snap)
    {
        top = snap.Root; last = snap.Progress with { Phase = ScanPhase.Enumerating };
        view = Resolve(top, viewPath) ?? top; if (selected != null) selected = Resolve(top, selected.FullPath);
        Render(true); UpdateStatus(); ApplyProgress();
    }

    void ApplyProgress()
    {
        var f = scanning ? last.Fraction ?? 0 : 1;
        progressFill.Width = progressTrack.Bounds.Width * Math.Clamp(f, 0, 1);
    }

    static bool Same(string a, string b) => string.Equals(a.TrimEnd('\\', '/'), b.TrimEnd('\\', '/'), OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    static DiskNode? Resolve(DiskNode from, string path)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var node = from;
        while (true)
        {
            if (Same(node.FullPath, path)) return node;
            DiskNode? next = null;
            foreach (var c in node.Children)
                if (c.Kind == NodeKind.Directory && (Same(c.FullPath, path) || path.StartsWith(c.FullPath.TrimEnd('\\', '/') + System.IO.Path.DirectorySeparatorChar, comparison))) { next = c; break; }
                else if (c.Kind == NodeKind.File && Same(c.FullPath, path)) return c;
            if (next == null) return null;
            node = next;
        }
    }

    // ---------- navigation and rendering ----------

    LayoutOptions Options()
    {
        var (min, depth) = Detail[(int)Math.Round(detail.Value) - 1];
        var free = view != null && top != null && ReferenceEquals(view, top) && space is { TotalBytes: > 0 } && Same(space.Name, scanRoot) ? space.FreeBytes : 0;
        return new LayoutOptions(depth, min, 18, 2, 48, null, free);
    }

    void Render(bool animate)
    {
        SyncModeVisibility();
        if (mode == Mode.DuplicateImages)
        {
            emptyMap.IsVisible = false;
            var targetFolder = view?.FullPath ?? scanRoot;
            if (targetFolder.Length > 0) dups.ScanFolder(targetFolder);
            UpdateChrome(); RenderInspector(); UpdateSummary();
            return;
        }
        if (view == null) return;
        var step = (int)Math.Round(detail.Value) - 1;
        switch (mode)
        {
            case Mode.Sunburst: sun.SetView(view, RingDetail[step].Rings, RingDetail[step].MinDegrees / 360, animate); break;
            case Mode.List: list.SetView(view, listScope); break;
            default: map.SetView(view, Options(), animate); break;
        }
        emptyMap.IsVisible = view.Size <= 0 && !scanning;
        UpdateChrome(); RenderInspector(); UpdateSummary();
    }

    void Go(DiskNode node, bool history = true)
    {
        if (view == null || node.Kind != NodeKind.Directory || ReferenceEquals(node, view)) return;
        if (history) Remember();
        view = node; viewPath = node.FullPath; selected = null; focusedExtension = null;
        if (mode != Mode.DuplicateImages) Active(null);
        Render(true);
    }

    void Step(List<Place> from, List<Place> to)
    {
        if (from.Count == 0 || top == null) return;
        var place = from[^1]; from.RemoveAt(from.Count - 1);
        if (Resolve(top, place.Path) is not { Kind: NodeKind.Directory } target) { UpdateChrome(); return; }
        to.Add(Here());
        restoring = true;
        try
        {
            if (place.Mode != mode) SetMode(place.Mode);
            if (place.ListScope != listScope) SetListScope(place.ListScope);
            if ((search.Text ?? "") != place.Query || !selectedExtensions.SetEquals(place.Extensions))
            {
                selectedExtensions.Clear();
                foreach (var ext in place.Extensions) selectedExtensions.Add(ext);
                list.ActiveExtensions = selectedExtensions;
                search.Text = place.Query;
                searchTimer?.Stop();
                ApplyFilter();
            }
            if (!ReferenceEquals(target, view)) { view = target; viewPath = target.FullPath; selected = null; focusedExtension = null; if (mode != Mode.DuplicateImages) Active(null); Render(true); }
            var pick = place.Selected is { } path ? Resolve(top, path) : null;
            if (mode != Mode.DuplicateImages) Active(pick);
        }
        finally { restoring = false; UpdateChrome(); }
    }

    void UpdateChrome()
    {
        back.IsEnabled = backStack.Count > 0; forward.IsEnabled = forwardStack.Count > 0; up.IsEnabled = view?.Parent != null;
        rescan.IsEnabled = scanRoot != "" && (!scanning || mode == Mode.DuplicateImages && !dups.IsScanning);
        crumbs.Children.Clear();
        var chain = new List<DiskNode>();
        for (var n = view; n != null; n = n.Parent) chain.Insert(0, n);
        if (chain.Count == 0 && scanRoot.Length > 0)
        {
            crumbs.Children.Add(Label(System.IO.Path.GetFileName(scanRoot.TrimEnd('\\', '/')) is { Length: > 0 } nm ? nm : scanRoot, Scale.Body, FontWeight.SemiBold, "Ink"));
        }
        else
        {
            var from = Math.Max(0, chain.Count - 4);
            if (from > 0) crumbs.Children.Add(Label("…", Scale.Body, key: "Subtle"));
            for (var i = from; i < chain.Count; i++)
            {
                var node = chain[i]; var current = i == chain.Count - 1;
                if (i > from || from > 0) crumbs.Children.Add(Label("›", Scale.Caption, key: "Subtle"));
                var b = new Button
                {
                    Content = Label(node.Name == "" ? node.FullPath : node.Name, Scale.Body, current ? FontWeight.SemiBold : FontWeight.Normal, current ? "Ink" : "Muted"),
                    Padding = new Thickness(8, 3), BorderThickness = new Thickness(0), CornerRadius = new CornerRadius(Scale.PillRadius), MaxWidth = 180,
                    Cursor = current ? Cursor.Default : new Cursor(StandardCursorType.Hand)
                }.Res(Button.BackgroundProperty, current ? "HoverTint" : "Transparent");
                ToolTip.SetTip(b, $"{node.FullPath}（{DiskText.Size(node.Size)}）");
                b.Click += (_, _) => Go(node);
                crumbs.Children.Add(b);
            }
        }
        statFree.Text = space is { TotalBytes: > 0 } s ? "可用 " + DiskText.Size(s.FreeBytes) + " / " + DiskText.Size(s.TotalBytes) : "";
        freeFill.Width = space is { TotalBytes: > 0 } s2 ? 120 * Math.Clamp(1 - s2.FreeBytes / (double)s2.TotalBytes, 0, 1) : 0;
    }

    void UpdateStatus()
    {
        var files = scanning ? last.Files : top?.FileCount ?? 0; var bytes = scanning ? last.Bytes : top?.Size ?? 0;
        statFiles.Text = DiskText.Count(files) + " 個檔案"; statSize.Text = DiskText.Size(bytes);
        statTime.Text = scanning ? last.Elapsed.TotalSeconds.ToString("0.0") + " 秒" : last.Elapsed > TimeSpan.Zero ? "耗時 " + last.Elapsed.TotalSeconds.ToString("0.0") + " 秒" : "";
        statPath.Text = scanning && last.CurrentPath != "" ? "正在讀取 " + last.CurrentPath : last.Errors > 0 && !scanning ? DiskText.Count(last.Errors) + " 個位置無法存取" : "";
        if (scanning) map.Scanning = sun.Scanning = Ancestors(last.CurrentPath);
        else if (map.Scanning.Count > 0) map.Scanning = sun.Scanning = new HashSet<string>();
        UpdateChrome();
    }

    HashSet<string> Ancestors(string current)
    {
        var set = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        try { for (var p = current; !string.IsNullOrEmpty(p) && p.Length >= scanRoot.Length; p = System.IO.Path.GetDirectoryName(p)) set.Add(p); } catch { }
        return set;
    }

    // ---------- filter ----------

    void ApplyFilter()
    {
        var text = search.Text ?? "";
        if (categories.Count > 0) text += " type:" + string.Join("|", categories.Select(c => c.ToString().ToLowerInvariant()));
        if (selectedExtensions.Count > 0) text += " ext:" + string.Join("|", selectedExtensions);
        if (!DiskFilter.TryParse(text, out var next, out var error)) { filterError = error ?? "無法解讀篩選條件"; UpdateSummary(); return; }
        filterError = ""; filter = next;
        map.Dimmed = sun.Dimmed = list.Dimmed = next is null ? null : n => n.Kind switch { NodeKind.Directory => next.MatchedSize(n) == 0, NodeKind.File or NodeKind.Aggregate => next.MatchedSize(n) == 0, _ => true };
        list.Filter = next;
        UpdateSummary(); RenderInspector();
    }

    void UpdateSummary()
    {
        hint.Inlines?.Clear();
        if (mode == Mode.DuplicateImages)
        {
            hint.Res(TextBlock.ForegroundProperty, "Muted");
            hint.Text = "單擊卡片在右側並排比對畫質 · 點左上角標籤切換保留／待清理 · 雙擊開啟檔案總管";
            return;
        }
        if (filterError != "") { hint.Text = filterError; hint.Res(TextBlock.ForegroundProperty, "Error"); return; }
        hint.Res(TextBlock.ForegroundProperty, "Muted");
        if (filter != null && view != null)
        {
            var m = filter.MatchedSize(view);
            var extTag = selectedExtensions.Count > 0 ? "（" + string.Join("、", selectedExtensions.Select(e => e == "none" ? "無副檔名" : e)) + "） · " : "";
            hint.Text = extTag + "符合 " + DiskText.Size(m) + " · 占 " + (view.Name == "" ? view.FullPath : view.Name) + " 的 " + DiskText.Percent(m, view.Size);
        }
        else hint.Text = mode switch {
            Mode.Sunburst => "點擊放大 · 點中央回上層 · Shift+點擊選取 · 數字鍵 1-4 切換檢視",
            Mode.List => listScope switch
            {
                DiskListView.Scope.LargestFiles => "此資料夾之下最大的檔案 · 點右側 + 加入待清理",
                DiskListView.Scope.Extensions => "依副檔名聚合排行 · 單擊查看最大檔案 · 雙擊展開全部檔案",
                _ => "雙擊資料夾進入 · 點欄位排序 · 點右側 + 加入待清理"
            },
            _ => "點擊放大 · Shift+點擊選取 · Ctrl+點擊加入待清理 · 右鍵更多" };
    }

    // ---------- tooltip and menu ----------

    void ShowTip(DiskNode? node, Point at)
    {
        if (node == null || view == null || mode == Mode.DuplicateImages) { tip.Opacity = 0; return; }
        var color = node.Kind == NodeKind.FreeSpace ? "StrokeStrong" : "Cat" + node.Category;
        var share = view.Size > 0 ? Math.Clamp(node.Size / (double)view.Size, 0, 1) : 0;
        var rows = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 16, RowSpacing = 2 };
        void Add(string k, string v) { var r = rows.RowDefinitions.Count; rows.RowDefinitions.Add(new RowDefinition(GridLength.Auto)); var a = Label(k, Scale.Caption, key: "Muted"); var b = Label(v, Scale.Caption, FontWeight.Medium); b.HorizontalAlignment = HorizontalAlignment.Right; Grid.SetRow(a, r); Grid.SetRow(b, r); Grid.SetColumn(b, 1); rows.Children.Add(a); rows.Children.Add(b); }
        Add("大小", DiskText.Size(node.Size));
        Add("占目前資料夾", DiskText.Percent(node.Size, view.Size));
        if (node.Kind != NodeKind.FreeSpace)
        {
            if (node.Kind == NodeKind.File && node.Extension.Length > 0) Add("副檔名", node.Extension);
            Add(node.Kind == NodeKind.File ? "類型" : "包含檔案", node.Kind == NodeKind.File ? DiskText.Category(node.Category) : DiskText.Count(node.FileCount) + " 個");
            Add("最近修改", DiskText.Ago(node.LastWriteUtc));
            if (node.Issue == NodeIssue.AccessDenied) Add("狀態", "無法存取");
        }
        var title = Label(DiskText.Name(node), Scale.Body, FontWeight.SemiBold); title.TextWrapping = TextWrapping.Wrap; title.TextTrimming = TextTrimming.None;
        var headerRow = Row(8, new Border { Width = 9, Height = 9, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, color), title);
        var children = new List<Control> { headerRow, Meter(share, color, 4), rows };
        if (node.Kind is NodeKind.File or NodeKind.Directory)
        {
            var actionNote = Label(InCollector(node) ? "✓ 已在待清理清單（Ctrl+點擊移除）" : (node.Kind == NodeKind.Directory ? "點擊放大 · Ctrl+點擊加入待清理" : "點擊選取 · Ctrl+點擊加入待清理"),
                Scale.Footnote, key: InCollector(node) ? "Error" : "Subtle");
            children.Add(Rule());
            children.Add(actionNote);
        }
        tip.Child = Column(6, children.ToArray());
        tip.Measure(new Size(310, double.PositiveInfinity));
        var size = tip.DesiredSize;
        Canvas.SetLeft(tip, Math.Max(4, Math.Min(at.X + 16, ActiveView.Bounds.Width - size.Width - 6)));
        Canvas.SetTop(tip, Math.Max(4, Math.Min(at.Y + 18, ActiveView.Bounds.Height - size.Height - 6)));
        tip.Opacity = 1;
    }

    void ShowMenu(DiskNode node, Point at)
    {
        tip.Opacity = 0;
        var flyout = new MenuFlyout();
        MenuItem Item(string text, string icon, Action run, bool danger = false)
        {
            var item = new MenuItem { Header = text, Icon = Icons.Make(icon, 15, danger ? "Error" : "Muted") };
            if (danger) item.Res(MenuItem.ForegroundProperty, "Error");
            item.Click += (_, _) => run(); return item;
        }
        flyout.Items.Add(Item("在檔案總管顯示", Icons.Folder, () => Report(FileActions.Reveal(node.FullPath, scanRoot), "")));
        if (node.Kind == NodeKind.Directory)
        {
            flyout.Items.Add(Item("放大到此資料夾", Icons.Plus, () => Go(node)));
            flyout.Items.Add(Item("掃描此資料夾重複圖片", Icons.DuplicateImages, () => OpenDuplicateImagesFor(node)));
            flyout.Items.Add(Item("重新掃描此資料夾", Icons.Retry, () => RescanFolder(node)));
        }
        else if (node.Kind == NodeKind.File)
        {
            var token = node.Extension.Length > 0 ? node.Extension : "none";
            var extLabel = node.Extension.Length > 0 ? node.Extension : "無副檔名";
            flyout.Items.Add(Item($"只突顯「{extLabel}」檔案", Icons.Search, () =>
            {
                if (!selectedExtensions.Remove(token)) selectedExtensions.Add(token);
                list.ActiveExtensions = selectedExtensions;
                ApplyFilter();
            }));
        }
        flyout.Items.Add(Item("複製路徑", Icons.Copy, async () => { if (TopLevel.GetTopLevel(map)?.Clipboard is { } c) await c.SetTextAsync(node.FullPath); problem.Show("Ok", "已複製路徑。"); }));
        flyout.Items.Add(new Separator());
        if (node.Kind is NodeKind.File or NodeKind.Directory && node.Parent != null)
            flyout.Items.Add(InCollector(node) ? Item("從待清理移除", Icons.Trash, () => Uncollect(node)) : Item("加入待清理（Ctrl+點擊）", Icons.Plus, () => Collect(node)));
        flyout.Items.Add(Item("立即移到資源回收筒…", Icons.Trash, () => AskDelete(node), danger: true));
        flyout.ShowAt(ActiveView, true);
    }

    // ---------- actions ----------

    void Report(ActionResult result, string success)
    {
        if (result.Status == ActionStatus.Done) { if (success != "") problem.Show("Ok", success); else problem.Hide(); return; }
        problem.Show("Warn", result.Status switch {
            ActionStatus.NotSupported => "這個系統不支援這項動作。", ActionStatus.NotFound => "找不到這個項目，可能已被移動或刪除。",
            ActionStatus.OutsideRoot => "這個項目不在掃描範圍內。", _ => result.Message ?? "動作沒有完成。" });
    }

    void AskDelete(DiskNode node)
    {
        if (scanning || tree == null || node.Kind is not (NodeKind.File or NodeKind.Directory) || node.Parent == null) return;
        var detailText = node.FullPath + "\n" + DiskText.Size(node.Size) + (node.Kind == NodeKind.Directory ? " · " + DiskText.Count(node.FileCount) + " 個檔案" : "");
        AppWindow.Confirm(owner, "移到資源回收筒？", "可以從資源回收筒還原，不會永久刪除。", "移到資源回收筒", () => {
            if (disposed || scanning || tree?.Find(node.FullPath) is not { } live || !ReferenceEquals(live, node)) return;
            var result = FileActions.MoveToRecycleBin(node.FullPath, scanRoot);
            if (result.Status != ActionStatus.Done) { Report(result, ""); return; }
            space = DriveCatalog.Find(scanRoot);
            if (ReferenceEquals(view, node) && node.Parent != null) { view = node.Parent; viewPath = view.FullPath; }
            tree.Remove(node); collector.Remove(node); dups.RemoveDeletedPaths([node.FullPath]);
            selected = null; SyncCollector(); Active(null); Render(true); UpdateStatus();
            problem.Show("Ok", "已移到資源回收筒。");
        }, danger: true, detail: detailText);
    }

    async void RescanFolder(DiskNode node)
    {
        if (tree == null || scanning) return;
        var mine = session; var source = cts = new CancellationTokenSource();
        scanning = true; UpdateChrome();
        problem.Show("Busy", "正在重新掃描 " + node.Name + "…");
        try {
            await tree.RescanAsync(node, null, source.Token); if (session != mine) return;
            view = tree.Find(viewPath) ?? tree.Root; viewPath = view.FullPath;
            selected = selected == null ? null : tree.Find(selected.FullPath); Active(selected);
            problem.Show("Ok", "已更新 " + node.Name + "。");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { if (session == mine) problem.Show("Warn", ex.Message); }
        finally { if (session == mine) { scanning = false; Render(true); UpdateStatus(); } }
    }

    // ---------- inspector & 待清理 collector ----------

    static long[] Breakdown(DiskNode n)
    {
        var sizes = new long[Enum.GetValues<FileCategory>().Length];
        void Walk(DiskNode x)
        {
            if (x.CategorySizes is { } c && x.Kind == NodeKind.Directory) { for (var i = 0; i < Math.Min(c.Length, sizes.Length); i++) sizes[i] += c[i]; return; }
            if (x.Kind == NodeKind.Directory) foreach (var k in x.Children) Walk(k); else sizes[(int)x.Category] += x.Size;
        }
        Walk(n); return sizes;
    }

    readonly List<DiskNode> collector = new();
    readonly Border collectorBar = new();
    readonly TextBlock collectorText = Label("", Scale.Body, FontWeight.SemiBold);
    bool reviewing;

    bool InCollector(DiskNode n)
    {
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        for (var x = n; x != null; x = x.Parent)
            if (collector.Any(c => ReferenceEquals(c, x) || string.Equals(c.FullPath, x.FullPath, cmp))) return true;
        return false;
    }

    void ToggleCollect(DiskNode n)
    {
        if (scanning || n.Kind is not (NodeKind.File or NodeKind.Directory) || n.Parent == null) return;
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (collector.FirstOrDefault(c => ReferenceEquals(c, n) || string.Equals(c.FullPath, n.FullPath, cmp)) is { } existing) Uncollect(existing);
        else if (!InCollector(n)) Collect(n);
    }

    void Collect(DiskNode n)
    {
        if (scanning || n.Kind is not (NodeKind.File or NodeKind.Directory) || n.Parent == null || InCollector(n)) return;
        collector.RemoveAll(c => { for (var x = c.Parent; x != null; x = x.Parent) if (ReferenceEquals(x, n)) return true; return false; });
        collector.Add(n); SyncCollector(); RenderInspector();
    }

    void Uncollect(DiskNode n) { collector.Remove(n); if (collector.Count == 0) reviewing = false; SyncCollector(); RenderInspector(); }

    void SyncCollector()
    {
        var paths = collector.Select(c => c.FullPath).ToHashSet(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        map.Marked = paths; sun.Marked = paths; list.Marked = paths;
        collectorBar.IsVisible = collector.Count > 0;
        var sum = collector.Sum(c => c.Size);
        var pctNote = top is { Size: > 0 } ? $"（占掃描範圍 {DiskText.Percent(sum, top.Size)}）" : "";
        collectorText.Text = $"待清理 {collector.Count} 項 · 可釋放 {DiskText.Size(sum)}{pctNote}";
    }

    void AddPathsToCollector(IReadOnlyList<string> paths)
    {
        if (scanning || paths.Count == 0) return;
        var added = 0;
        foreach (var path in paths)
        {
            DiskNode? target = tree?.Find(path);
            if (target == null)
            {
                try
                {
                    var fi = new FileInfo(path);
                    if (!fi.Exists) continue;
                    var dirNode = tree?.Find(fi.DirectoryName ?? "") ?? view ?? top;
                    if (dirNode == null) continue;
                    var ext = fi.Extension.ToLowerInvariant();
                    target = new DiskNode
                    {
                        Name = fi.Name, FullPath = fi.FullName, Parent = dirNode,
                        Kind = NodeKind.File, Extension = ext, Category = FileCategories.Classify(ext),
                        Size = fi.Length, FileCount = 1, LastWriteUtc = fi.LastWriteTimeUtc
                    };
                }
                catch { continue; }
            }
            if (!InCollector(target))
            {
                collector.Add(target);
                added++;
            }
        }
        SyncCollector();
        RenderInspector();
        if (added > 0) problem.Show("Ok", $"已將 {added} 張重複圖片加入下方待清理收集籃。");
        else problem.Show("Idle", "勾選的圖片已在待清理收集籃中。");
    }

    void RecycleDuplicateEntries(IReadOnlyList<ImageEntry> entries)
    {
        if (scanning || entries.Count == 0) return;
        var root = scanRoot;
        var items = entries.ToArray();
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var selectedPaths = items.Select(item => item.FullPath).ToHashSet(comparer);
        var selectedGroups = dups.Groups.Where(group => group.Items.Any(item => selectedPaths.Contains(item.FullPath))).ToArray();
        var total = items.Sum(i => i.Size);
        var detailText = string.Join("\n", items.Take(8).Select(i => i.FullPath)) + (items.Length > 8 ? "\n… 另 " + (items.Length - 8) + " 張圖片" : "");
        AppWindow.Confirm(owner, "將重複圖片移到資源回收筒？",
            $"共 {items.Length} 張冗餘圖片（約 {DiskText.Size(total)}），每組皆已保留原圖，且移至資源回收筒後仍可隨時還原。",
            "移到資源回收筒", () =>
            {
                if (disposed || scanning || dups.IsScanning || !string.Equals(scanRoot, root, DiskPaths.Comparison)) return;
                var removed = new List<string>();
                var failed = new List<string>();
                var touchedFoldedDirs = new HashSet<DiskNode>();
                var keepers = new Dictionary<string, ImageEntry>(comparer);
                foreach (var group in selectedGroups)
                {
                    var keeper = group.Items.FirstOrDefault(item => !selectedPaths.Contains(item.FullPath) && FileActions.MatchesScannedImage(item, root));
                    if (keeper == null) continue;
                    foreach (var item in group.Items)
                        if (selectedPaths.Contains(item.FullPath)) keepers[item.FullPath] = keeper;
                }

                foreach (var item in items)
                {
                    if (dups.IsDirectoryProtected(item.DirectoryPath) || !keepers.TryGetValue(item.FullPath, out var keeper) ||
                        !FileActions.MatchesScannedImage(keeper, root) || !FileActions.MatchesScannedImage(item, root))
                    {
                        failed.Add(item.Name);
                        continue;
                    }
                    var result = FileActions.MoveToRecycleBin(item.FullPath, root);
                    if (result.Status != ActionStatus.Done) { failed.Add(item.Name); continue; }
                    removed.Add(item.FullPath);
                    collector.RemoveAll(c => comparer.Equals(c.FullPath, item.FullPath));
                    if (tree?.Find(item.FullPath) is { } liveNode) tree.Remove(liveNode);
                    else if (tree?.Find(item.DirectoryPath) is { Kind: NodeKind.Directory } parentDir) touchedFoldedDirs.Add(parentDir);
                }

                dups.RemoveDeletedPaths(removed);
                space = DriveCatalog.Find(scanRoot);
                SyncCollector();
                Render(true);
                UpdateStatus();
                if (tree != null && touchedFoldedDirs.Count > 0) _ = RescanFoldedDirectoriesAsync(tree, touchedFoldedDirs, session, cts?.Token ?? CancellationToken.None);

                if (failed.Count == 0) problem.Show("Ok", $"已將 {removed.Count} 張重複圖片移到資源回收筒（約 {DiskText.Size(total)}）。");
                else problem.Show("Warn", $"已清理 {removed.Count} 張；{failed.Count} 張未能移除（{string.Join("、", failed.Take(3))}）。");
            }, danger: true, detail: detailText);
    }

    void PointChart(DiskNode? n) { if (mode == Mode.Sunburst) sun.Highlight(n); else if (mode == Mode.Treemap) map.Highlight(n); }

    void SyncInspectorHover(DiskNode? hovered)
    {
        string? targetPath = null;
        if (hovered != null && view != null && inspectorItemRows.Count > 0)
        {
            for (var x = hovered; x != null && !ReferenceEquals(x, view); x = x.Parent)
                if (inspectorItemRows.ContainsKey(x.FullPath)) { targetPath = x.FullPath; break; }
        }
        if (targetPath == chartHoveredPath) return;
        if (chartHoveredPath != null && inspectorItemRows.TryGetValue(chartHoveredPath, out var prev))
            prev.Res(Border.BackgroundProperty, "Transparent");
        chartHoveredPath = targetPath;
        if (chartHoveredPath != null && inspectorItemRows.TryGetValue(chartHoveredPath, out var cur))
            cur.Res(Border.BackgroundProperty, "AccentSoft");
    }

    void RenderReview()
    {
        inspectorItemRows.Clear(); chartHoveredPath = null;
        var total = collector.Sum(c => c.Size);
        var head = SubCard(Column(4,
            Row(6, Icons.Make(Icons.Trash, 14, "Error"), Label("待清理收集籃", Scale.Caption, FontWeight.SemiBold, "Error")),
            Label(DiskText.Size(total), Scale.LargeTitle + 2, FontWeight.Bold),
            Label($"共 {collector.Count} 個項目 · 移至資源回收筒後仍可還原", Scale.Secondary, key: "Muted")), new Thickness(12, 10));
        inspector.Children.Add(head);

        var actions = Row(8,
            Action("全部移到資源回收筒", RecycleCollected, Icons.Trash, primary: true, danger: true),
            Action("返回檢視", () => { reviewing = false; RenderInspector(); }));
        ((Button)actions.Children[0]).IsEnabled = !scanning;
        inspector.Children.Add(actions);

        var rows = Column(4);
        foreach (var c in collector.OrderByDescending(c => c.Size).ToArray())
        {
            var node = c;
            var name = Label(DiskText.Name(c), Scale.Body, FontWeight.SemiBold); name.TextTrimming = TextTrimming.CharacterEllipsis;
            var path = Label(c.Parent?.FullPath ?? "", Scale.Caption, key: "Subtle"); path.TextTrimming = TextTrimming.CharacterEllipsis;
            var remove = IconButton(Icons.Close, "從待清理移除「" + DiskText.Name(c) + "」", () => Uncollect(node));
            remove.Width = remove.Height = 26;
            var line = Columns("Auto,*,Auto,Auto",
                Icons.Make(c.Kind == NodeKind.Directory ? Icons.Folder : Icons.Link, 15, "Error"),
                WithMargin(Column(1, name, path), new Thickness(8, 0)),
                Label(DiskText.Size(c.Size), Scale.Secondary, FontWeight.SemiBold, "Ink"),
                WithMargin(remove, new Thickness(4, 0, 0, 0)));
            foreach (var x in line.Children) x.VerticalAlignment = VerticalAlignment.Center;
            var cardRow = SubCard(line, new Thickness(10, 7));
            cardRow.PointerEntered += (_, _) => PointChart(node);
            cardRow.PointerExited += (_, _) => PointChart(null);
            rows.Children.Add(cardRow);
        }
        inspector.Children.Add(rows);
    }

    void RenderDuplicateInspector()
    {
        if (dups.Focused is not { } focus)
        {
            var targetFolder = view?.FullPath ?? scanRoot;
            var statusPill = new StatusPill(dups.IsScanning ? "正在分析影像" : "圖片去重模式", Scale.Caption);
            statusPill.Set(dups.IsScanning ? "Busy" : "Ok");
            var infoCard = SubCard(Column(6,
                statusPill,
                Label(view?.Name is { Length: > 0 } nm ? nm : targetFolder, Scale.Title, FontWeight.SemiBold),
                Hint("同時執行兩階段智慧比對：\n1. 8 KB 首尾預雜湊 + SHA-256 找出 100% 完全一致的圖片副本；\n2. 64-bit DCT 感知雜湊 (pHash) + 8×8 結構均值 + 4×4 空間色彩網格找出縮放、轉檔或微調過的相似照片。", "Muted", Scale.Caption),
                Rule(),
                Hint("每組自動保留最高解析度與無損格式原圖，您也可鎖定參考目錄避免原圖檔被勾選。", "Subtle", Scale.Caption)), new Thickness(12, 10));
            inspector.Children.Add(infoCard);
            return;
        }

        var (group, item) = focus;
        var keeper = dups.GetGroupKeeper(group);
        var isSameAsKeeper = Same(keeper.FullPath, item.FullPath);
        var isChecked = dups.CheckedPaths.Contains(item.FullPath);
        var isProt = dups.IsDirectoryProtected(item.DirectoryPath);

        Control MakePreviewBox(ImageEntry entry, string badgeText, string badgeTone, bool solidError = false)
        {
            var img = new Image { Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            var ph = Icons.Make(Icons.Image, 22, "Subtle");
            ph.HorizontalAlignment = HorizontalAlignment.Center; ph.VerticalAlignment = VerticalAlignment.Center;
            var stage = new Grid { Children = { ph, img } };
            DuplicateImagesView.AttachThumbnail(entry.FullPath, img, ph, 420);

            var tag = new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5), Margin = new Thickness(5),
                HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top,
                BorderThickness = new Thickness(1),
                Child = Label(badgeText, Scale.Footnote, FontWeight.Bold, solidError ? "OnFill" : badgeTone)
            }.Res(Border.BackgroundProperty, solidError ? "Error" : "Surface")
             .Res(Border.BorderBrushProperty, solidError ? "Error" : badgeTone);
            stage.Children.Add(tag);

            var frame = new Border
            {
                Height = 96, CornerRadius = new CornerRadius(8), ClipToBounds = true, BorderThickness = new Thickness(1), Child = stage
            }.Res(Border.BackgroundProperty, "MapBg").Res(Border.BorderBrushProperty, "Stroke");

            var titleLine = Label(entry.Name, Scale.Secondary, FontWeight.SemiBold);
            titleLine.TextTrimming = TextTrimming.CharacterEllipsis;
            var specLine = Label($"{entry.ResolutionText} · {entry.Extension.TrimStart('.').ToUpperInvariant()} · {DiskText.Size(entry.Size)}", Scale.Caption, key: "Muted");
            return SubCard(Column(3, frame, titleLine, specLine), new Thickness(9, 7));
        }

        var headPill = new StatusPill($"第 #{group.Index} 組並排比對", Scale.Caption);
        headPill.Set(group.IsExact ? "Ok" : "Busy");

        var compareStack = Column(6,
            Columns("*,Auto", headPill, Label(group.IsExact ? "100% 完全一致" : $"{group.MaxSimilarityPercent:0.#}% 相似", Scale.Caption, FontWeight.SemiBold, group.IsExact ? "Ok" : "Accent")),
            MakePreviewBox(keeper, "✓ 保留基準圖", "Ok"));

        if (!isSameAsKeeper)
            compareStack.Children.Add(MakePreviewBox(item, isChecked ? "✓ 已勾選待清理" : "保留中（未勾選）", isChecked ? "Error" : "Ok", solidError: isChecked));

        // Comparison metric grid
        var kv = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 12, RowSpacing = 3 };
        void Pair(string k, string v, string valueTone = "Ink")
        {
            var r = kv.RowDefinitions.Count; kv.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            var a = Label(k, Scale.Caption, key: "Muted");
            var b = Label(v, Scale.Caption, FontWeight.Medium, valueTone);
            b.HorizontalAlignment = HorizontalAlignment.Right; b.TextTrimming = TextTrimming.CharacterEllipsis;
            Grid.SetRow(a, r); Grid.SetRow(b, r); Grid.SetColumn(b, 1); kv.Children.Add(a); kv.Children.Add(b);
        }

        Pair("比對結果", group.IsExact ? "SHA-256 內容完全一致" : $"{group.MaxSimilarityPercent:0.0}% 視覺構圖相似", group.IsExact ? "Ok" : "Accent");
        if (!isSameAsKeeper && keeper.Pixels > 0 && item.Pixels > 0)
        {
            var pxDiff = item.Pixels == keeper.Pixels ? "與基準畫素相同"
                : item.Pixels < keeper.Pixels ? $"比基準少 {Math.Round((1 - item.Pixels / (double)keeper.Pixels) * 100)}%"
                : $"比基準多 {Math.Round((item.Pixels / (double)keeper.Pixels - 1) * 100)}%";
            Pair("畫素差異", pxDiff, item.Pixels < keeper.Pixels ? "Warn" : "Ink");
        }
        else Pair("影像解析度", item.ResolutionText);

        if (!isSameAsKeeper)
        {
            var delta = item.Size - keeper.Size;
            var deltaStr = delta == 0 ? "檔案大小完全相同" : delta > 0 ? $"比基準大 {DiskText.Size(delta)}" : $"比基準小 {DiskText.Size(-delta)}";
            Pair("大小比較", deltaStr);
        }
        Pair("修改時間", DiskText.Ago(item.LastWriteUtc));
        Pair("目錄狀態", isProt ? "已鎖定保護（不自動勾選）" : "一般目錄", isProt ? "Ok" : "Muted");

        var pathBox = new SelectableTextBlock { Text = item.FullPath, FontSize = Scale.Footnote, TextWrapping = TextWrapping.Wrap }
            .Res(TextBlock.ForegroundProperty, "Subtle");

        var actions = new WrapPanel { ItemSpacing = 5, LineSpacing = 5 };
        actions.Children.Add(Action("只留這張", () => dups.KeepOnly(group, item), Icons.Check, primary: true));
        actions.Children.Add(Action(isChecked ? "改為保留" : "標記清理", () => dups.ToggleCheck(group, item), isChecked ? Icons.Check : Icons.Trash));
        actions.Children.Add(Action(isProt ? "解除目錄保護" : "保護所在目錄", () => dups.ToggleFolderProtection(item.DirectoryPath), Icons.Lock));
        actions.Children.Add(Action("開啟位置", () => Report(FileActions.Reveal(item.FullPath, scanRoot), ""), Icons.Folder));

        compareStack.Children.Add(SubCard(Column(6, kv, Rule(), actions, pathBox), new Thickness(10, 8)));
        inspector.Children.Add(compareStack);
    }

    void RenderFocusedExtension(ExtensionStat ext, DiskNode scopeNode)
    {
        var color = "Cat" + ext.Category;
        var pill = new StatusPill("已選取副檔名", Scale.Caption);
        pill.Set("Busy");
        var closeBtn = IconButton(Icons.Close, "取消選取（Esc）", () =>
        {
            focusedExtension = null;
            list.SelectExtension(null);
        });
        closeBtn.Width = closeBtn.Height = 24;

        var titleLbl = Label(ext.DisplayName, Scale.Title1, FontWeight.Bold);
        if (ext.Extension.StartsWith('.')) titleLbl.FontFamily = new FontFamily(Palette.MonoStack);
        var catTag = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2),
            Child = Label(DiskText.Category(ext.Category), Scale.Caption, FontWeight.SemiBold, "Muted")
        }.Res(Border.BackgroundProperty, "IdleSoft");

        var kv = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12, RowSpacing = 3 };
        void Pair(string k, string v) { var r = kv.RowDefinitions.Count; kv.RowDefinitions.Add(new RowDefinition(GridLength.Auto)); var a = Label(k, Scale.Secondary, key: "Muted"); var b = Label(v, Scale.Secondary, FontWeight.Medium); Grid.SetRow(a, r); Grid.SetRow(b, r); Grid.SetColumn(b, 1); kv.Children.Add(a); kv.Children.Add(b); }
        Pair("占目前資料夾", DiskText.Percent(ext.Size, scopeNode.Size));
        Pair("檔案總數", DiskText.Count(ext.FileCount) + " 個");
        Pair("平均檔案大小", DiskText.Size(ext.AverageSize));
        Pair("最近修改", DiskText.Ago(ext.LastWriteUtc));

        var cardItems = new List<Control>
        {
            Columns("*,Auto", pill, closeBtn),
            Row(8, new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, color), titleLbl, catTag),
            Label(DiskText.Size(ext.Size), Scale.LargeTitle + 2, FontWeight.Bold),
            Meter(ext.Size / (double)Math.Max(1, scopeNode.Size), color, 6),
            WithMargin(kv, new Thickness(0, 4, 0, 0))
        };

        if (ext.Filterable)
        {
            var isFiltered = selectedExtensions.Contains(ext.FilterToken);
            var actions = new WrapPanel { ItemSpacing = 6, LineSpacing = 6, Margin = new Thickness(0, 6, 0, 0) };
            actions.Children.Add(Action("列出全部檔案", () => DrillDownExtension(ext), Icons.ArrowRight, primary: true));
            actions.Children.Add(Action(isFiltered ? "取消篩選" : "在圖表突顯", () =>
            {
                if (!isFiltered)
                {
                    selectedExtensions.Clear();
                    selectedExtensions.Add(ext.FilterToken);
                    list.ActiveExtensions = selectedExtensions;
                    SetMode(Mode.Treemap);
                    ApplyFilter();
                }
                else ToggleExtensionFilter(ext);
            }, Icons.Search));
            cardItems.Add(Rule());
            cardItems.Add(actions);
        }

        inspector.Children.Add(SubCard(Column(6, cardItems.ToArray()), new Thickness(12, 10)));

        var topFiles = ExtensionSummary.TopFiles(scopeNode, ext.Extension, 10);
        if (topFiles.Count > 0)
        {
            var fileList = Column(2);
            foreach (var f in topFiles)
            {
                var keyBrush = "Cat" + f.Category;
                IBrush BarB() => owner.TryFindResource(keyBrush, owner.ActualThemeVariant, out var v) && v is IBrush br ? br : Brushes.Gray;
                var swatch = new Border { Width = 9, Height = 9, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, keyBrush);
                fileList.Children.Add(BuildInspectorNodeRow(f, ext.Size, topFiles[0].Size, BarB(), swatch));
            }
            inspector.Children.Add(Column(6, Label($"最大的 {ext.DisplayName} 檔案（點 + 加入待清理）", Scale.Caption, FontWeight.SemiBold, "Subtle"), fileList));
        }
        else
        {
            inspector.Children.Add(Hint("此副檔名的檔案皆為已合併計算的小檔案。", "Subtle", Scale.Caption));
        }
    }

    void RenderExtensionBreakdown(DiskNode n, Control headerSwitcher)
    {
        var extStats = ExtensionSummary.Build(n);
        if (extStats.Count == 0)
        {
            inspector.Children.Add(Column(6, headerSwitcher, Hint("尚無可統計的檔案副檔名。", "Subtle")));
            return;
        }

        var total = Math.Max(1, extStats.Sum(s => s.Size));
        var topDonut = extStats.Take(8).ToList();
        var restBytes = extStats.Skip(8).Sum(s => s.Size);
        var catRank = new Dictionary<FileCategory, int>();
        var donutSlices = new List<(string Key, string Brush, double Value, double Opacity, double Shade)>();
        foreach (var s in topDonut)
        {
            catRank.TryGetValue(s.Category, out var seen);
            catRank[s.Category] = seen + 1;
            var op = selectedExtensions.Count == 0 || (s.Filterable && selectedExtensions.Contains(s.FilterToken)) ? 1d : .25;
            donutSlices.Add((s.Extension, "Cat" + s.Category, s.Size, op, Math.Min(seen * .15, .36)));
        }
        if (restBytes > 0)
            donutSlices.Add(("__rest__", "CatOther", restBytes, selectedExtensions.Count == 0 ? .8 : .25, .18));

        var defaultTop = DiskText.Size(total);
        var defaultSub = selectedExtensions.Count > 0 ? $"已篩選 {selectedExtensions.Count} 種" : DiskText.Count(extStats.Count) + " 種副檔名";
        var donut = new DonutChart(132, 15).SetKeyed(donutSlices, defaultTop, defaultSub);
        donut.HorizontalAlignment = HorizontalAlignment.Center;
        donut.Margin = new Thickness(0, 2, 0, 4);

        var rows = Column(2);
        var shown = extStats.Take(14).ToList();
        var maxExtSize = Math.Max(1, shown[0].Size);
        foreach (var s in shown)
        {
            var stat = s;
            var on = stat.Filterable && selectedExtensions.Contains(stat.FilterToken);
            var brushKey = "Cat" + stat.Category;
            var extName = Label(stat.DisplayName, Scale.Body, on ? FontWeight.Bold : FontWeight.SemiBold, on ? "Accent" : "Ink");
            if (stat.Extension.StartsWith('.')) extName.FontFamily = new FontFamily(Palette.MonoStack);
            var countTag = Label(DiskText.Count(stat.FileCount) + " 個", Scale.Caption, key: "Subtle");
            var pctLbl = Label(DiskText.Percent(stat.Size, total), Scale.Secondary, FontWeight.SemiBold);
            pctLbl.MinWidth = 38; pctLbl.TextAlignment = TextAlignment.Right;

            var line = Columns("Auto,*,Auto,Auto",
                new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, brushKey),
                WithMargin(Row(6, extName, countTag), new Thickness(8, 0, 6, 0)),
                Label(DiskText.Size(stat.Size), Scale.Secondary, key: "Muted"),
                WithMargin(pctLbl, new Thickness(6, 0, 0, 0)));
            foreach (var c in line.Children) c.VerticalAlignment = VerticalAlignment.Center;

            var bar = Meter(stat.Size / (double)maxExtSize, brushKey, 4);
            bar.Margin = new Thickness(18, 3, 0, 0);

            var rowBtn = new Button
            {
                Content = Column(1, line, bar), Padding = new Thickness(8, 5),
                HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                BorderThickness = new Thickness(0), CornerRadius = new CornerRadius(Scale.ControlRadius),
                Cursor = stat.Filterable ? new Cursor(StandardCursorType.Hand) : Cursor.Default
            }.Res(Button.BackgroundProperty, on ? "AccentSoft" : "Transparent");
            ToolTip.SetTip(rowBtn, stat.Filterable
                ? (on ? $"再按一次取消篩選 {stat.DisplayName}" : $"點擊在圖表突顯所有 {stat.DisplayName}（{DiskText.Category(stat.Category)}，平均 {DiskText.Size(stat.AverageSize)}）")
                : stat.DisplayName);
            var hoverTop = DiskText.Size(stat.Size);
            var hoverSub = stat.DisplayName + " · " + DiskText.Percent(stat.Size, total);
            rowBtn.PointerEntered += (_, _) => { if (!on) rowBtn.Res(Button.BackgroundProperty, "HoverTint"); donut.Highlight(stat.Extension, hoverTop, hoverSub); };
            rowBtn.PointerExited += (_, _) => { if (!on) rowBtn.Res(Button.BackgroundProperty, "Transparent"); donut.Highlight(null, defaultTop, defaultSub); };
            if (stat.Filterable)
                rowBtn.Click += (_, _) => ToggleExtensionFilter(stat);
            rows.Children.Add(rowBtn);
        }

        if (extStats.Count > shown.Count)
        {
            var remBytes = extStats.Skip(shown.Count).Sum(s => s.Size);
            var openFullTable = new Button
            {
                Content = Label($"查看全部 {DiskText.Count(extStats.Count)} 種副檔名完整排行（其餘 {DiskText.Size(remBytes)}）→", Scale.Caption, FontWeight.SemiBold, "Accent"),
                Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(8, 4),
                Cursor = new Cursor(StandardCursorType.Hand), HorizontalAlignment = HorizontalAlignment.Left
            };
            openFullTable.Click += (_, _) => OpenExtensionsTable();
            rows.Children.Add(openFullTable);
        }
        else if (mode != Mode.List || listScope != DiskListView.Scope.Extensions)
        {
            var openFullTable = new Button
            {
                Content = Label("展開完整副檔名統計表 →", Scale.Caption, FontWeight.SemiBold, "Accent"),
                Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(8, 4),
                Cursor = new Cursor(StandardCursorType.Hand), HorizontalAlignment = HorizontalAlignment.Left
            };
            openFullTable.Click += (_, _) => OpenExtensionsTable();
            rows.Children.Add(openFullTable);
        }

        Control filterClearRow = Gap();
        if (selectedExtensions.Count > 0)
        {
            var clearExtBtn = Action($"清除副檔名篩選（{selectedExtensions.Count}）", () =>
            {
                selectedExtensions.Clear();
                list.ActiveExtensions = selectedExtensions;
                ApplyFilter();
            });
            clearExtBtn.Height = 24; clearExtBtn.Padding = new Thickness(10, 0);
            filterClearRow = clearExtBtn;
        }

        var sec = Column(6, headerSwitcher, donut);
        if (selectedExtensions.Count > 0) sec.Children.Add(filterClearRow);
        sec.Children.Add(rows);
        inspector.Children.Add(sec);
    }

    internal void OpenExtensionsTable()
    {
        Remember();
        if (mode != Mode.List)
        {
            mode = Mode.List; setMode((int)Mode.List);
            SyncModeVisibility();
        }
        SetListScope(DiskListView.Scope.Extensions);
    }

    void RecycleCollected()
    {
        if (scanning || collector.Count == 0) return;
        var items = collector.ToArray(); var total = items.Sum(c => c.Size);
        var detailText = string.Join("\n", items.Take(8).Select(c => c.FullPath)) + (items.Length > 8 ? "\n… 另 " + (items.Length - 8) + " 項" : "");
        AppWindow.Confirm(owner, "移到資源回收筒？", items.Length + " 個項目，共 " + DiskText.Size(total) + "。可以從資源回收筒還原，不會永久刪除。", "全部移到資源回收筒", () => {
            if (disposed || scanning) return;
            var done = 0; var failed = new List<string>();
            var removedPaths = new List<string>();
            var touchedFoldedDirs = new HashSet<DiskNode>();
            foreach (var n in items)
            {
                var live = tree?.Find(n.FullPath);
                var existsOnDisk = n.Kind == NodeKind.Directory ? Directory.Exists(n.FullPath) : File.Exists(n.FullPath);
                if (live == null && !existsOnDisk) { failed.Add(DiskText.Name(n)); continue; }
                var result = FileActions.MoveToRecycleBin(n.FullPath, scanRoot);
                if (result.Status != ActionStatus.Done) { failed.Add(DiskText.Name(n)); continue; }
                removedPaths.Add(n.FullPath);
                if (live != null && tree != null)
                {
                    for (var x = view; x != null; x = x.Parent) if (ReferenceEquals(x, live)) { view = live.Parent; viewPath = view!.FullPath; break; }
                    tree.Remove(live);
                }
                else if (n.Parent is { Kind: NodeKind.Directory } pDir && tree != null) touchedFoldedDirs.Add(pDir);
                collector.Remove(n); done++;
            }
            dups.RemoveDeletedPaths(removedPaths);
            space = DriveCatalog.Find(scanRoot);
            if (collector.Count == 0) reviewing = false;
            selected = null; SyncCollector(); if (mode != Mode.DuplicateImages) Active(null); Render(true); UpdateStatus();
            if (tree != null && touchedFoldedDirs.Count > 0) _ = RescanFoldedDirectoriesAsync(tree, touchedFoldedDirs, session, cts?.Token ?? CancellationToken.None);
            if (failed.Count == 0) problem.Show("Ok", "已將 " + done + " 個項目移到資源回收筒，釋放約 " + DiskText.Size(total) + "。");
            else problem.Show("Warn", "已移除 " + done + " 個項目；" + failed.Count + " 個沒有完成（" + string.Join("、", failed.Take(3)) + (failed.Count > 3 ? "…" : "") + "），仍留在待清理。");
        }, danger: true, detail: detailText);
    }

    async Task RescanFoldedDirectoriesAsync(DiskTree activeTree, IEnumerable<DiskNode> dirs, int mine, CancellationToken token)
    {
        var updated = false;
        foreach (var dir in dirs)
        {
            if (disposed || session != mine || token.IsCancellationRequested) return;
            try
            {
                await activeTree.RescanAsync(dir, null, token);
                updated = true;
            }
            catch (OperationCanceledException) { return; }
            catch (InvalidOperationException) { }
        }
        if (updated && !disposed && session == mine && !token.IsCancellationRequested)
        {
            Render(false);
            UpdateStatus();
        }
    }

    Border BuildInspectorNodeRow(DiskNode c, long parentSize, long maxSiblingSize, IBrush barBrush, Control swatch)
    {
        var inBag = InCollector(c);
        var name = Label((c.Kind == NodeKind.Directory ? "▸ " : "") + DiskText.Name(c), Scale.Body, c.Kind == NodeKind.Directory ? FontWeight.Medium : FontWeight.Normal, inBag ? "Error" : "Ink");
        name.TextTrimming = TextTrimming.CharacterEllipsis;
        var pctLabel = Label(DiskText.Percent(c.Size, parentSize), Scale.Secondary, FontWeight.SemiBold);
        pctLabel.MinWidth = 38; pctLabel.TextAlignment = TextAlignment.Right;

        Control quickAdd = Gap();
        if (c.Kind is NodeKind.File or NodeKind.Directory && c.Parent != null)
        {
            var q = IconButton(inBag ? Icons.Check : Icons.Plus, inBag ? "從待清理移除" : "加入待清理清單", () => ToggleCollect(c));
            q.Width = q.Height = 24;
            if (inBag) q.Res(Button.BackgroundProperty, "ErrorSoft");
            quickAdd = q;
        }

        var line = Columns("Auto,*,Auto,Auto,Auto",
            swatch,
            WithMargin(name, new Thickness(8, 0, 6, 0)),
            Label(DiskText.Size(c.Size), Scale.Secondary, key: "Muted"),
            WithMargin(pctLabel, new Thickness(6, 0, 4, 0)),
            quickAdd);
        foreach (var x in line.Children) x.VerticalAlignment = VerticalAlignment.Center;

        var bar = MeterBrush(c.Size / (double)Math.Max(1, maxSiblingSize), barBrush, 4);
        bar.Margin = new Thickness(18, 3, 28, 0);

        var rowHost = new Border
        {
            Child = Column(1, line, bar), Padding = new Thickness(8, 5, 4, 5),
            CornerRadius = new CornerRadius(Scale.ControlRadius), Cursor = new Cursor(StandardCursorType.Hand)
        }.Res(Border.BackgroundProperty, "Transparent");
        ToolTip.SetTip(rowHost, c.Kind == NodeKind.Directory ? $"點擊放大「{DiskText.Name(c)}」 · Shift+點擊選取" : DiskText.Name(c));
        rowHost.PointerEntered += (_, _) => { rowHost.Res(Border.BackgroundProperty, "HoverTint"); PointChart(c); };
        rowHost.PointerExited += (_, _) => { rowHost.Res(Border.BackgroundProperty, chartHoveredPath == c.FullPath ? "AccentSoft" : "Transparent"); PointChart(null); };
        rowHost.PointerPressed += (_, e) =>
        {
            if (e.Source is Control src && src.GetVisualAncestors().Prepend(src).OfType<Button>().Any()) return;
            var pt = e.GetCurrentPoint(rowHost);
            if (pt.Properties.IsRightButtonPressed) { if (c.Kind is NodeKind.File or NodeKind.Directory) { Active(c); ShowMenu(c, new Point(40, 40)); } e.Handled = true; return; }
            if (!pt.Properties.IsLeftButtonPressed) return;
            if (e.KeyModifiers.HasFlag(KeyModifiers.Control)) { ToggleCollect(c); e.Handled = true; return; }
            if (e.KeyModifiers.HasFlag(KeyModifiers.Shift) || e.KeyModifiers.HasFlag(KeyModifiers.Alt)) { Active(c); e.Handled = true; return; }
            if (c.Kind == NodeKind.Directory) Go(c);
            else if (c.Kind == NodeKind.File) Active(c);
            e.Handled = true;
        };
        inspectorItemRows[c.FullPath] = rowHost;
        return rowHost;
    }

    void RenderInspector()
    {
        inspector.Children.Clear();
        inspectorItemRows.Clear();
        chartHoveredPath = null;
        if (reviewing && collector.Count > 0) { RenderReview(); return; }
        if (mode == Mode.DuplicateImages) { RenderDuplicateInspector(); return; }
        if (mode == Mode.List && listScope == DiskListView.Scope.Extensions && focusedExtension != null && view != null)
        {
            RenderFocusedExtension(focusedExtension, view);
            return;
        }

        var n = selected ?? view; if (n == null) return;
        var isView = selected == null; var color = "Cat" + n.Category;

        var badgePill = new StatusPill(isView ? "目前資料夾" : "已選取項目", Scale.Caption);
        badgePill.Set(isView ? "Idle" : "Busy");
        var clearSelBtn = !isView ? IconButton(Icons.Close, "取消選取（Esc）", () => Active(null)) : null;
        if (clearSelBtn != null) clearSelBtn.Width = clearSelBtn.Height = 24;
        var topBadgeRow = clearSelBtn != null ? (Control)Columns("*,Auto", badgePill, clearSelBtn) : badgePill;

        var pathBox = new SelectableTextBlock { Text = n.FullPath, FontSize = Scale.Caption, TextWrapping = TextWrapping.Wrap }.Res(TextBlock.ForegroundProperty, "Muted");
        var whole = space is { TotalBytes: > 0 } ? space.TotalBytes : top?.Size ?? 1;

        var kv = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12, RowSpacing = 3 };
        void Pair(string k, string v) { var r = kv.RowDefinitions.Count; kv.RowDefinitions.Add(new RowDefinition(GridLength.Auto)); var a = Label(k, Scale.Secondary, key: "Muted"); var b = Label(v, Scale.Secondary, FontWeight.Medium); Grid.SetRow(a, r); Grid.SetRow(b, r); Grid.SetColumn(b, 1); kv.Children.Add(a); kv.Children.Add(b); }
        Pair(space is { TotalBytes: > 0 } ? "占整個磁碟" : "占掃描範圍", DiskText.Percent(n.Size, whole));
        if (n.Parent != null) Pair("占上層資料夾", DiskText.Percent(n.Size, n.Parent.Size));
        if (n.Kind == NodeKind.File && n.Extension.Length > 0) Pair("副檔名", n.Extension);
        if (n.Kind == NodeKind.File && DuplicateImageScanner.CanPreviewImage(n.Extension))
        {
            if (imageDimensions.TryGetValue(n.FullPath, out var cachedDims))
            {
                if (cachedDims.Width > 0 && cachedDims.Height > 0) Pair("影像尺寸", $"{cachedDims.Width} × {cachedDims.Height} px");
            }
            else if (!TreemapView.Animated)
            {
                var (iw, ih) = DuplicateImageScanner.TryReadDimensions(n.FullPath);
                imageDimensions[n.FullPath] = (iw, ih);
                if (iw > 0 && ih > 0) Pair("影像尺寸", $"{iw} × {ih} px");
            }
            else
            {
                var r = kv.RowDefinitions.Count;
                kv.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
                var dimKey = Label("影像尺寸", Scale.Secondary, key: "Muted");
                var dimVal = Label("讀取中…", Scale.Secondary, FontWeight.Medium);
                Grid.SetRow(dimKey, r); Grid.SetRow(dimVal, r); Grid.SetColumn(dimVal, 1);
                kv.Children.Add(dimKey); kv.Children.Add(dimVal);
                var imgPath = n.FullPath;
                var mine = session;
                _ = Task.Run(() => DuplicateImageScanner.TryReadDimensions(imgPath)).ContinueWith(t =>
                {
                    if (t.IsFaulted) return;
                    var dims = t.Result;
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (disposed || session != mine) return;
                        if (imageDimensions.Count >= 4096)
                        {
                            foreach (var k in imageDimensions.Keys.Take(1024).ToArray())
                                imageDimensions.Remove(k);
                        }
                        imageDimensions[imgPath] = dims;
                        if (dims.Width > 0 && dims.Height > 0) dimVal.Text = $"{dims.Width} × {dims.Height} px";
                        else { dimKey.IsVisible = false; dimVal.IsVisible = false; }
                    });
                }, TaskScheduler.Default);
            }
        }
        else Pair("包含檔案", DiskText.Count(n.FileCount));
        if (n.Kind == NodeKind.Directory) Pair("子資料夾", DiskText.Count(n.DirectoryCount));
        Pair("最近修改", DiskText.Ago(n.LastWriteUtc));

        var headChildren = new List<Control>
        {
            topBadgeRow,
            Row(8, new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, color),
                Label(n.Name == "" ? n.FullPath : n.Name, Scale.Title, FontWeight.SemiBold))
        };

        // Inline live thumbnail preview when inspecting an image file in Treemap / Sunburst / List!
        if (!isView && n.Kind == NodeKind.File && DuplicateImageScanner.CanPreviewImage(n.Extension))
        {
            var previewImg = new Image { Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            var ph = Icons.Make(Icons.Image, 24, "Subtle");
            ph.HorizontalAlignment = HorizontalAlignment.Center; ph.VerticalAlignment = VerticalAlignment.Center;
            var stage = new Grid { Children = { ph, previewImg } };
            DuplicateImagesView.AttachThumbnail(n.FullPath, previewImg, ph, 420);
            headChildren.Add(new Border
            {
                Height = 136, CornerRadius = new CornerRadius(8), ClipToBounds = true, BorderThickness = new Thickness(1), Child = stage
            }.Res(Border.BackgroundProperty, "MapBg").Res(Border.BorderBrushProperty, "Stroke"));
        }

        headChildren.Add(pathBox);
        headChildren.Add(Label(DiskText.Size(n.Size), Scale.LargeTitle + 2, FontWeight.Bold));
        headChildren.Add(Meter(n.Size / (double)Math.Max(1, whole), isView ? "Accent" : color, 6));
        headChildren.Add(WithMargin(kv, new Thickness(0, 4, 0, 0)));

        if (!isView && n.Kind is NodeKind.File or NodeKind.Directory)
        {
            var actions = new WrapPanel { ItemSpacing = 6, LineSpacing = 6, Margin = new Thickness(0, 6, 0, 0) };
            if (n.Parent != null)
                actions.Children.Add(InCollector(n) ? Action("移出待清理", () => Uncollect(n)) : Action("加入待清理", () => Collect(n), Icons.Plus, primary: true));
            if (n.Kind == NodeKind.Directory)
            {
                actions.Children.Add(Action("放大進入", () => Go(n), Icons.ArrowRight));
                actions.Children.Add(Action("圖片去重", () => OpenDuplicateImagesFor(n), Icons.DuplicateImages));
            }
            actions.Children.Add(Action("檔案總管", () => Report(FileActions.Reveal(n.FullPath, scanRoot), ""), Icons.Folder));
            var del = Action("回收筒", () => AskDelete(n), Icons.Trash, danger: true); del.IsEnabled = !scanning;
            actions.Children.Add(del);
            headChildren.Add(Rule());
            headChildren.Add(actions);
        }
        else if (isView && n.Kind == NodeKind.Directory)
        {
            var folderBar = new WrapPanel { ItemSpacing = 6, LineSpacing = 6, Margin = new Thickness(0, 4, 0, 0) };
            var revealBtn = Action("開啟位置", () => Report(FileActions.Reveal(n.FullPath, scanRoot), ""), Icons.Folder);
            revealBtn.Height = 26; revealBtn.Padding = new Thickness(10, 0);
            var dedupBtn = Action("圖片去重", () => SetMode(Mode.DuplicateImages), Icons.DuplicateImages);
            dedupBtn.Height = 26; dedupBtn.Padding = new Thickness(10, 0);
            folderBar.Children.Add(revealBtn);
            folderBar.Children.Add(dedupBtn);
            if (n.Parent != null)
            {
                var collectCur = Action(InCollector(n) ? "移出待清理" : "加入待清理", () => ToggleCollect(n), Icons.Plus);
                collectCur.Height = 26; collectCur.Padding = new Thickness(10, 0);
                folderBar.Children.Add(collectCur);
            }
            headChildren.Add(folderBar);
        }

        inspector.Children.Add(SubCard(Column(6, headChildren.ToArray()), new Thickness(12, 10)));

        // Sunburst Root View: offers a 2-pill switcher between Subfolder Branch Key and Extension Ranking!
        if (mode == Mode.Sunburst && isView && !sun.ColorByAge && n.Kind == NodeKind.Directory && n.Children.Count > 0)
        {
            var sunSwitch = Segmented([("子項目", null), ("副檔名", null)], 62, inspectorByExtension ? 1 : 0,
                idx => { inspectorByExtension = idx == 1; RenderInspector(); }, out _, "排行模式", height: 22);
            var sunBar = Columns("*,Auto",
                Label(inspectorByExtension ? "副檔名排行（點擊突顯）" : "子項目排行（點 + 待清理）", Scale.Caption, FontWeight.SemiBold, "Subtle"),
                sunSwitch);
            foreach (var c in sunBar.Children) c.VerticalAlignment = VerticalAlignment.Center;

            if (inspectorByExtension)
            {
                RenderExtensionBreakdown(n, sunBar);
                return;
            }

            var kids = n.Children.Where(c => c.Size > 0).Take(14).ToList();
            var listed = kids.Sum(c => c.Size);
            var keyList = Column(2);
            foreach (var c in kids)
            {
                var hue = sun.BranchColor(c);
                IBrush Brush() => hue is { } h ? new SolidColorBrush(h) : sun.TryFindResource("StrokeStrong", sun.ActualThemeVariant, out var v) && v is IBrush br ? br : Brushes.Gray;
                var swatch = new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3), Background = Brush() };
                keyList.Children.Add(BuildInspectorNodeRow(c, n.Size, kids[0].Size, Brush(), swatch));
            }
            if (n.Size > listed && n.Children.Count > kids.Count)
                keyList.Children.Add(WithMargin(Label("其餘 " + DiskText.Count(n.Children.Count - kids.Count) + " 項 · " + DiskText.Size(n.Size - listed), Scale.Secondary, key: "Subtle"), new Thickness(8, 4, 0, 0)));
            inspector.Children.Add(Column(6, sunBar, keyList));
            return;
        }

        if (n.Kind == NodeKind.Directory)
        {
            var breakdownSwitch = Segmented([("類型分布", null), ("副檔名", null)], 64, inspectorByExtension ? 1 : 0,
                idx => { inspectorByExtension = idx == 1; RenderInspector(); }, out _, "統計維度", height: 22);
            var switchHeader = Columns("*,Auto",
                Label(inspectorByExtension ? "副檔名排行（點擊篩選）" : "類型分布（點擊篩選）", Scale.Caption, FontWeight.SemiBold, "Subtle"),
                breakdownSwitch);
            foreach (var c in switchHeader.Children) c.VerticalAlignment = VerticalAlignment.Center;

            if (inspectorByExtension)
            {
                RenderExtensionBreakdown(n, switchHeader);
                return;
            }

            var sizes = Breakdown(n); var total = Math.Max(1, sizes.Sum());
            var order = Enumerable.Range(0, sizes.Length).Where(i => sizes[i] > 0).OrderByDescending(i => sizes[i]).ToArray();
            if (order.Length > 0)
            {
                var defaultCenterTop = DiskText.Size(total);
                var defaultCenterSub = categories.Count > 0 ? $"已篩選 {categories.Count} 類" : DiskText.Count(order.Length) + " 種類型";
                var donut = new DonutChart(132, 15).Set(order.Select(i => ("Cat" + (FileCategory)i, (double)sizes[i], categories.Count == 0 || categories.Contains((FileCategory)i) ? 1d : .25)),
                    defaultCenterTop, defaultCenterSub);
                donut.HorizontalAlignment = HorizontalAlignment.Center; donut.Margin = new Thickness(0, 2, 0, 4);
                var legend = Column(2);
                foreach (var i in order)
                {
                    var cat = (FileCategory)i; var on = categories.Contains(cat);
                    var brushKey = "Cat" + cat;
                    var catSizeStr = DiskText.Size(sizes[i]);
                    var catPctStr = DiskText.Category(cat) + " · " + DiskText.Percent(sizes[i], total);
                    var row = Columns("Auto,*,Auto,Auto", new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, brushKey), Label(DiskText.Category(cat), Scale.Body, on ? FontWeight.SemiBold : FontWeight.Normal),
                        Label(catSizeStr, Scale.Secondary, key: "Muted"), Label(DiskText.Percent(sizes[i], total), Scale.Secondary, FontWeight.SemiBold));
                    row.ColumnSpacing = 10; ((Control)row.Children[3]).MinWidth = 38; ((TextBlock)row.Children[3]).TextAlignment = TextAlignment.Right;
                    foreach (var c in row.Children) c.VerticalAlignment = VerticalAlignment.Center;
                    var b = new Button
                    {
                        Content = row, Padding = new Thickness(8, 5), HorizontalAlignment = HorizontalAlignment.Stretch,
                        HorizontalContentAlignment = HorizontalAlignment.Stretch, BorderThickness = new Thickness(0),
                        CornerRadius = new CornerRadius(Scale.ControlRadius), Cursor = new Cursor(StandardCursorType.Hand)
                    }.Res(Button.BackgroundProperty, on ? "AccentSoft" : "Transparent");
                    Avalonia.Automation.AutomationProperties.SetName(b, "只顯示" + DiskText.Category(cat));
                    ToolTip.SetTip(b, on ? "再按一次取消篩選" : "點擊只突顯" + DiskText.Category(cat));
                    b.PointerEntered += (_, _) => { if (!categories.Contains(cat)) b.Res(Button.BackgroundProperty, "HoverTint"); donut.Highlight(brushKey, catSizeStr, catPctStr); };
                    b.PointerExited += (_, _) => { if (!categories.Contains(cat)) b.Res(Button.BackgroundProperty, "Transparent"); donut.Highlight(null, defaultCenterTop, defaultCenterSub); };
                    b.Click += (_, _) => { if (!categories.Remove(cat)) categories.Add(cat); ApplyFilter(); };
                    legend.Children.Add(b);
                }
                var catBlock = Column(6, switchHeader, donut);
                if (categories.Count > 0)
                {
                    var clearCatBtn = Action($"清除類型篩選（{categories.Count}）", () => { categories.Clear(); ApplyFilter(); });
                    clearCatBtn.Height = 24; clearCatBtn.Padding = new Thickness(10, 0);
                    catBlock.Children.Add(clearCatBtn);
                }
                catBlock.Children.Add(legend);
                inspector.Children.Add(catBlock);
            }

            if (n.Children.Count > 0)
            {
                var biggest = n.Children.Where(c => c.Size > 0).Take(8).ToList();
                if (biggest.Count > 0)
                {
                    var topList = Column(2);
                    foreach (var c in biggest)
                    {
                        var keyBrush = c.Kind == NodeKind.Aggregate ? "StrokeStrong" : "Cat" + c.Category;
                        IBrush BarB() => owner.TryFindResource(keyBrush, owner.ActualThemeVariant, out var v) && v is IBrush br ? br : Brushes.Gray;
                        var swatch = new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, keyBrush);
                        topList.Children.Add(BuildInspectorNodeRow(c, n.Size, biggest[0].Size, BarB(), swatch));
                    }
                    inspector.Children.Add(Column(6, Label("最大的子項目", Scale.Caption, FontWeight.SemiBold, "Subtle"), topList));
                }
            }
        }
    }

    static Control MeterBrush(double fraction, IBrush brush, double height)
    {
        fraction = Math.Clamp(fraction, .01, 1);
        var grid = new Grid { Height = height, ColumnDefinitions = new ColumnDefinitions(), HorizontalAlignment = HorizontalAlignment.Stretch };
        grid.ColumnDefinitions.Add(new ColumnDefinition(fraction, GridUnitType.Star)); grid.ColumnDefinitions.Add(new ColumnDefinition(1 - fraction + .0001, GridUnitType.Star));
        grid.Children.Add(new Border { CornerRadius = new CornerRadius(height / 2), Background = brush });
        return new Border { Child = grid, CornerRadius = new CornerRadius(height / 2), ClipToBounds = true }.Res(Border.BackgroundProperty, "IdleSoft");
    }

    static Control Meter(double fraction, string brush, double height)
    {
        fraction = Math.Clamp(fraction, .01, 1);
        var grid = new Grid { Height = height, ColumnDefinitions = new ColumnDefinitions(), HorizontalAlignment = HorizontalAlignment.Stretch };
        grid.ColumnDefinitions.Add(new ColumnDefinition(fraction, GridUnitType.Star)); grid.ColumnDefinitions.Add(new ColumnDefinition(1 - fraction + .0001, GridUnitType.Star));
        grid.Children.Add(new Border { CornerRadius = new CornerRadius(height / 2) }.Res(Border.BackgroundProperty, brush));
        return new Border { Child = grid, CornerRadius = new CornerRadius(height / 2), ClipToBounds = true }.Res(Border.BackgroundProperty, "IdleSoft");
    }

    // ---------- test access ----------

    internal TreemapView Map => map;
    internal DiskListView ListView => list;
    internal DuplicateImagesView DuplicateView => dups;
    internal bool IsScanning => scanning;
    internal DiskNode? ViewNode => view;
    internal DiskTree? Tree => tree;
    internal Task WaitScanAsync(TimeSpan timeout) => Task.Run(async () => { var end = DateTime.UtcNow + timeout; while (scanning && DateTime.UtcNow < end) await Task.Delay(50); });
    internal void SetQuery(string text) { search.Text = text; searchTimer?.Stop(); ApplyFilter(); }
    internal string FilterError => filterError;
    internal void GoTop() { if (top != null) Go(top); }
    internal void SetLargestFiles(bool on) => SetListScope(on ? DiskListView.Scope.LargestFiles : DiskListView.Scope.Children);
    internal void SetListScope(DiskListView.Scope s) { listScope = s; if (s != DiskListView.Scope.Extensions) focusedExtension = null; setListMode((int)s); Render(false); }
    internal void SetInspectorByExtension(bool on) { inspectorByExtension = on; RenderInspector(); }
    internal void CollectLargestForShot() { if (view != null) foreach (var c in view.Children.Where(c => c.Kind is NodeKind.File or NodeKind.Directory).Take(2)) Collect(c); }
    internal void ReviewForShot() { reviewing = true; RenderInspector(); }
    internal int CollectorCount => collector.Count;
    internal string HistoryCheck()
    {
        if (top == null || top.Children.FirstOrDefault(c => c.Kind == NodeKind.Directory && c.Children.Any(k => k.Kind == NodeKind.Directory)) is not { } a) return "no nested folder";
        Go(top, false); SetMode(Mode.Treemap); backStack.Clear(); forwardStack.Clear();
        Go(a); var b = a.Children.First(k => k.Kind == NodeKind.Directory); Go(b); SetMode(Mode.Sunburst);
        Step(backStack, forwardStack);
        if (mode != Mode.Treemap || !ReferenceEquals(view, b)) return $"back after mode switch: {mode} {view?.Name}";
        Step(backStack, forwardStack);
        if (!ReferenceEquals(view, a)) return "back went to " + view?.Name;
        Step(backStack, forwardStack);
        if (!ReferenceEquals(view, top)) return "second back went to " + view?.Name;
        Step(forwardStack, backStack);
        if (!ReferenceEquals(view, a)) return "forward went to " + view?.Name;
        Go(top, false); backStack.Clear(); forwardStack.Clear(); UpdateChrome();
        return "";
    }
    internal void MenuForShot() { if (view?.Children.FirstOrDefault(c => c.Kind == NodeKind.Directory) is { } d) { ActiveSelect(d); ShowMenu(d, new Point(100, 100)); } }
    void ActiveSelect(DiskNode d) { if (mode == Mode.Sunburst) sun.Select(d); else map.Select(d); }
    internal void ZoomTo(string path) { if (top != null && Resolve(top, path) is { Kind: NodeKind.Directory } n) Go(n); }
}
