using System.Diagnostics;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Presenters;
using Avalonia.Markup.Xaml.MarkupExtensions;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Suhang.Desktop;

/// The task manager: running programs with their icon, resource use and signature verdict. It is a plain control
/// hosted as the first tab of the security window. Nothing runs until the tab is shown (`Activate`); hiding the tab
/// or minimizing the window stops sampling, and `Dispose` releases the process inventory.
internal sealed class TaskManagerView : IDisposable
{
    public Control View { get; }
    readonly bool preview;
    readonly VPNDraft? vpnDraft;
    readonly Action<string, string>? vpnChange;
    bool vpnEditable;
    string vpnFilter = "";
    readonly List<(string Mode, string BaseTitle, Button Button, TextBlock Label)> vpnFilters = [];
    ProcessInventory? inventory;
    DispatcherTimer? timer;
    bool active, disposed, capturing, previewSeeded;
    int session;
    readonly ListBox list;
    readonly TextBox search;
    readonly Button clearSearchBtn;
    readonly CheckBox attention, grouped, haveTraffic;
    readonly HashSet<string> expandedPrograms = new(StringComparer.OrdinalIgnoreCase);
    readonly ToggleSwitch automatic;
    readonly TextBlock count, rateNote, detailTitle, detailReason, detailText, detailSummary;
    readonly TextBlock postureValidBadge, postureWarnBadge, postureDraftBadge;
    readonly Border postureDraftPill;
    readonly Border detailIconHost = new() { Width = 20, Height = 20, VerticalAlignment = VerticalAlignment.Center };
    readonly Notice problem = new();
    readonly Border empty;
    readonly StatusPill detailPill, detailAssessmentPill;
    readonly Button reverify, copy, revealPathBtn;
    readonly ScrollViewer detailScroll;
    readonly Dictionary<string, TextBlock> headings = new();
    internal RunningProgram[] Programs { get; set; } = [];
    string sort = "assessment";
    bool descending;
    // Name stretches; the numeric columns are right-aligned so units line up.
    string ProgramColumns => vpnDraft == null ? "3.2*,50,70,70,52,70,2*,1.55*" : "3.2*,52,44,44,68,68,48,66,1.95*,1.55*";
    const double TableMinWidth = 780, DetailShare = .28;
    static readonly (string Key, string Title, bool Numeric)[] ColumnSpecs = [
        ("name", "程式名稱", false), ("pid", "PID", true), ("receive", "下載", true), ("send", "上傳", true), ("cpu", "CPU", true), ("memory", "記憶體", true),
        ("assessment", "來源判斷", false), ("trust", "簽章狀態", false)];

    internal ListBox List => list;
    internal TextBox Search => search;
    internal CheckBox Attention => attention;
    internal Button Reverify => reverify;
    internal Border Empty => empty;
    internal ScrollViewer DetailScroll => detailScroll;
    internal TextBlock DetailReason => detailReason;
    internal TextBlock DetailText => detailText;
    internal StatusPill DetailPill => detailPill;
    internal bool IsSampling => timer?.IsEnabled == true;
    internal ProcessInventory? Inventory => inventory;

    public TaskManagerView(bool preview, VPNDraft? vpnDraft = null, Action<string, string>? vpnChange = null, Action? refresh = null, Control? programActions = null)
    {
        this.preview = preview;
        this.vpnDraft = vpnDraft;
        this.vpnChange = vpnChange;
        count = Label("正在讀取執行中的程式…", Scale.Secondary, key: "Muted");
        rateNote = Label("", Scale.Caption, key: "Subtle"); rateNote.IsVisible = false;
        reverify = Action("重新驗證簽章", () => { inventory?.Reverify(); _ = CaptureAsync(); });
        reverify.Height = 28; reverify.Padding = new Thickness(10, 0);
        (search, attention, automatic) = (new TextBox(), new CheckBox(), Switch());
        clearSearchBtn = IconButton(Icons.Close, "清除搜尋條件", () => { search.Text = ""; search.Focus(); });
        clearSearchBtn.Width = clearSearchBtn.Height = 22;
        clearSearchBtn.IsVisible = false;
        grouped = new CheckBox { Content = "依程式分組", IsChecked = true };
        haveTraffic = new CheckBox { Content = "有流量" };
        postureValidBadge = Label("有效 0", Scale.Caption, FontWeight.SemiBold, "Ok");
        postureWarnBadge = Label("需注意 0", Scale.Caption, FontWeight.SemiBold, "Warn");
        postureDraftBadge = Label("", Scale.Caption, FontWeight.SemiBold, "Accent");
        postureDraftPill = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2), IsVisible = false,
            Child = Row(5, new Border { Width = 6, Height = 6, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, "Accent"), postureDraftBadge)
        }.Res(Border.BackgroundProperty, "AccentSoft");

        var toolbar = BuildToolbar(refresh ?? Refresh, programActions);
        list = new ListBox();
        empty = new Border();
        var table = BuildTable();
        detailTitle = Label("", Scale.Section, FontWeight.SemiBold);
        detailPill = new StatusPill("", Scale.Caption);
        detailAssessmentPill = new StatusPill("", Scale.Caption) { IsVisible = false };
        detailSummary = Hint("", "Muted", Scale.Secondary);
        detailReason = Hint("", "Ink", Scale.Body);
        detailText = new SelectableTextBlock { FontSize = Scale.Secondary, TextWrapping = TextWrapping.Wrap }.Res(TextBlock.ForegroundProperty, "Muted");
        copy = Action("複製路徑", CopyPathAsync, Icons.Copy);
        copy.Height = 26; copy.Padding = new Thickness(10, 0);
        revealPathBtn = Action("開啟位置", RevealSelectedPath, Icons.Folder);
        revealPathBtn.Height = 26; revealPathBtn.Padding = new Thickness(10, 0);
        var details = BuildDetails();
        // The table takes the height; the detail panel sizes to its content but never beyond a share of the view, scrolling inside.
        detailScroll = new ScrollViewer { Content = details, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = DetailShare * 400 };
        ToolTip.SetTip(count, "依簽章、系統結構與 Windows 檔案保護判斷來源 · 本機驗證，不連線查詢吊銷 · — 表示未取得 · 簽章快取最長 30 秒 · CPU 依全部邏輯核心計算 · 1 MB = 1024 KB");

        var postureRow = Row(8,
            new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2),
                Child = Row(5, new Border { Width = 6, Height = 6, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, "Ok"), postureValidBadge)
            }.Res(Border.BackgroundProperty, "OkSoft"),
            new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2),
                Child = Row(5, new Border { Width = 6, Height = 6, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, "Warn"), postureWarnBadge)
            }.Res(Border.BackgroundProperty, "WarnSoft"),
            postureDraftPill);

        var footerLine = Columns("*,Auto", Column(2, count, rateNote), postureRow);
        footerLine.ColumnSpacing = 12;
        footerLine.Margin = new Thickness(0, 5, 0, 0);
        problem.Margin = new Thickness(0, 4, 0, 0);
        var root = Rows("Auto,*,Auto,Auto,Auto", toolbar, table, detailScroll, footerLine, problem);
        root.SizeChanged += (_, e) => detailScroll.MaxHeight = Math.Max(78, e.NewSize.Height * .24);
        View = root;
        search.TextChanged += (_, _) => { clearSearchBtn.IsVisible = !string.IsNullOrEmpty(search.Text); Render(); };
        attention.IsCheckedChanged += (_, _) => Render();
        grouped.IsCheckedChanged += (_, _) => Render();
        haveTraffic.IsCheckedChanged += (_, _) => Render();
        list.SelectionChanged += (_, _) => RenderDetails();
        RenderDetails();
        if (!preview && !OperatingSystem.IsWindows()) {
            problem.Show("Warn", "工作管理員與 Authenticode 憑證驗證需在 Windows 執行。");
            count.Text = "未取得 Windows 進程資料。"; reverify.IsEnabled = automatic.IsEnabled = false;
            ShowEmpty("此功能只能在 Windows 使用", "目前的系統沒有提供進程與簽章資料。");
        }
    }

    // ---------- lifecycle ----------

    /// The tab became visible: start sampling (or show the fixtures in a preview).
    public void Activate()
    {
        if (disposed || active) return;
        active = true; session++;
        if (preview) { if (!previewSeeded) { previewSeeded = true; SeedPreview(); } return; }
        if (!OperatingSystem.IsWindows()) return;
        inventory = new ProcessInventory();
        timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
        timer.Tick += (_, _) => { if (automatic.IsChecked == true && IsShown) _ = CaptureAsync(); };
        timer.Start(); _ = CaptureAsync();
    }

    /// The tab was hidden: stop the timer and release the inventory (its sampler and signature workers).
    public void Deactivate()
    {
        if (!active) return;
        active = false; session++;
        timer?.Stop(); timer = null;
        var old = inventory; inventory = null;
        if (old != null) _ = Task.Run(old.Dispose);
        capturing = false; reverify.IsEnabled = OperatingSystem.IsWindows() || preview;
    }

    public void Dispose()
    {
        if (disposed) return;
        Deactivate(); disposed = true; Programs = [];
    }

    /// Sampling only while the tab is the visible one and its window is not minimized.
    bool IsShown => active && !disposed && View.IsAttachedToVisualTree() && TopLevel.GetTopLevel(View) is Window { WindowState: not WindowState.Minimized };

    // ---------- input ----------

    /// Ctrl+F / '/' focuses the search box, Esc clears active search, and F5 refreshes.
    public bool HandleKey(KeyEventArgs e)
    {
        var ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control) || (OperatingSystem.IsMacOS() && e.KeyModifiers.HasFlag(KeyModifiers.Meta));
        if ((e.Key == Key.F && ctrl) || (e.Key == Key.OemQuestion && e.KeyModifiers == KeyModifiers.None && e.Source is not TextBox))
        {
            search.Focus(); search.SelectAll(); return true;
        }
        if (e.Key == Key.Escape && !string.IsNullOrEmpty(search.Text))
        {
            search.Text = ""; return true;
        }
        if (e.Key == Key.F5) { _ = CaptureAsync(); return true; }
        return false;
    }

    public void Refresh() => _ = CaptureAsync();

    // ---------- building ----------

    Control BuildToolbar(Action refresh, Control? programActions)
    {
        search.Watermark = "搜尋程式、PID（/）";
        search.MinWidth = 122; search.MaxWidth = 160; search.Height = 28; search.MinHeight = 28;
        search.Padding = new Thickness(4, 3);
        search.InnerLeftContent = WithMargin(Icons.Make(Icons.Search, 13, "Subtle"), new Thickness(7, 0, 1, 0));
        search.InnerRightContent = WithMargin(clearSearchBtn, new Thickness(0, 0, 2, 0));
        AutomationProperties.SetName(search, "搜尋執行中的程式");

        attention.Content = "只看需注意項"; attention.VerticalAlignment = VerticalAlignment.Center;
        grouped.VerticalAlignment = VerticalAlignment.Center;
        haveTraffic.VerticalAlignment = VerticalAlignment.Center;
        automatic.IsChecked = true;
        AutomationProperties.SetName(automatic, "每三秒更新進程列表");

        var controls = new WrapPanel { ItemSpacing = 4, LineSpacing = 4, VerticalAlignment = VerticalAlignment.Center };
        controls.Children.Add(search);
        if (vpnDraft != null) {
            var segRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 1 };
            foreach (var (mode, title) in new[] { ("", "全部"), ("vpn-allow", "允許聯網"), ("block", "已封鎖"), ("traffic", "有流量") })
            {
                var lbl = Label(title, Scale.Caption, FontWeight.Medium, "Muted");
                var button = new Button
                {
                    Content = lbl, Height = 24, Padding = new Thickness(7, 0), CornerRadius = new CornerRadius(12),
                    BorderThickness = new Thickness(0), Cursor = new Cursor(StandardCursorType.Hand),
                    VerticalAlignment = VerticalAlignment.Center, VerticalContentAlignment = VerticalAlignment.Center
                }.Res(Button.BackgroundProperty, "Transparent");
                AutomationProperties.SetName(button, title);
                var m = mode;
                button.Click += (_, _) => { vpnFilter = m; RefreshVPNFilters(); Render(); };
                segRow.Children.Add(button);
                vpnFilters.Add((mode, title, button, lbl));
            }
            controls.Children.Add(new Border
            {
                Child = segRow, Padding = new Thickness(2), CornerRadius = new CornerRadius(14), BorderThickness = new Thickness(1),
                VerticalAlignment = VerticalAlignment.Center
            }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke"));
            RefreshVPNFilters();
        }

        foreach (var control in new Control[] { grouped, haveTraffic, attention })
            if (vpnDraft == null || control != haveTraffic) controls.Children.Add(WithMargin(control, new Thickness(2, 0, 0, 0)));

        var autoBox = Row(3, Label("自動", Scale.Caption, key: "Muted"), automatic);
        ToolTip.SetTip(autoBox, "每 3 秒自動取樣進程、流量與簽章狀態");
        controls.Children.Add(WithMargin(autoBox, new Thickness(1, 0, 0, 0)));

        var refreshButton = IconButton(Icons.Retry, "重新整理（F5）", refresh);
        refreshButton.Width = refreshButton.Height = 28;
        if (programActions is StackPanel sp)
            foreach (var b in sp.Children.OfType<Button>()) { b.Height = 28; b.Padding = new Thickness(11, 0); }

        var actions = programActions == null ? Row(5, refreshButton, reverify) : Row(5, refreshButton, reverify, programActions);
        actions.VerticalAlignment = VerticalAlignment.Center;
        var toolbar = Columns("*,Auto", controls, actions);
        toolbar.ColumnSpacing = 8;
        toolbar.Margin = new Thickness(0, 0, 0, 6);
        return toolbar;
    }

    Control BuildTable()
    {
        list.SelectionMode = SelectionMode.Single; list.Padding = new Thickness(0); list.BorderThickness = new Thickness(0); list.Background = Brushes.Transparent;
        AutomationProperties.SetName(list, "執行中的程式與簽章驗證結果");
        list.ItemTemplate = new FuncDataTemplate<RunningProgram>((item, _) => item == null ? new Border() : BuildRow(item));
        list.Styles.Add(new Style(x => x.OfType<ListBoxItem>()) {
            Setters = { new Setter(ListBoxItem.PaddingProperty, new Thickness(0)), new Setter(ListBoxItem.MinHeightProperty, 0.0), new Setter(ListBoxItem.HorizontalContentAlignmentProperty, HorizontalAlignment.Stretch) }
        });
        list.Styles.Add(new Style(x => x.OfType<ListBoxItem>().Class(":pointerover").Template().OfType<ContentPresenter>()) {
            Setters = { new Setter(ContentPresenter.BackgroundProperty, new DynamicResourceExtension("HoverTint")) }
        });
        foreach (var state in new[] { ":selected", ":selected:pointerover", ":selected:pressed" })
            list.Styles.Add(new Style(x => x.OfType<ListBoxItem>().Class(state).Template().OfType<ContentPresenter>()) { Setters = { new Setter(ContentPresenter.BackgroundProperty, new DynamicResourceExtension("AccentSoft")) } });

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions(ProgramColumns), Margin = new Thickness(12, 0, 12, 0), ColumnSpacing = 8 };
        for (var i = 0; i < ColumnSpecs.Length; i++) {
            var (key, title, numeric) = ColumnSpecs[i];
            var label = Label(title, Scale.Caption, FontWeight.SemiBold, "Muted"); headings[key] = label;
            // The name column starts after the program icon, like its rows.
            var button = new Button {
                Content = label, Background = Brushes.Transparent, BorderThickness = new Thickness(0),
                Padding = new Thickness(key == "name" ? ProgramIconView.Size + 8 : 0, 6, 0, 6),
                Cursor = new Cursor(StandardCursorType.Hand),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = numeric ? HorizontalAlignment.Right : HorizontalAlignment.Left
            };
            AutomationProperties.SetName(button, "依" + title + "排序");
            button.Click += (_, _) => {
                descending = sort == key ? !descending : key is "cpu" or "memory" or "receive" or "send";
                sort = key; Render();
            };
            Grid.SetColumn(button, vpnDraft != null && i > 0 ? i + 2 : i); header.Children.Add(button);
        }
        if (vpnDraft != null) {
            foreach (var (col, title, tip) in new[] {
                (1, "允許", "勾選後允許此程式透過選定的 USB 代理連接外網"),
                (2, "封鎖", "勾選後禁止此程式連接外網；兩欄皆不勾選時首次聯外將彈窗詢問")
            }) {
                var permission = Label(title, Scale.Caption, FontWeight.SemiBold, "Muted");
                permission.HorizontalAlignment = HorizontalAlignment.Center;
                permission.VerticalAlignment = VerticalAlignment.Center;
                ToolTip.SetTip(permission, tip);
                Grid.SetColumn(permission, col);
                header.Children.Add(permission);
            }
        }
        empty.VerticalAlignment = VerticalAlignment.Top; empty.Child = EmptyState.Make(Icons.Apps, "正在讀取執行中的程式…");
        var body = new Grid { Children = { list, empty } };
        var headerBar = new Border { Child = header, BorderThickness = new Thickness(0, 0, 0, 1) }
            .Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "LineStrong");
        var grid = Rows("Auto,*", headerBar, body);
        var minWidth = TableMinWidth;
        grid.MinWidth = minWidth;
        var scroll = new ScrollViewer { Content = grid, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled };
        // A horizontal ScrollViewer measures its content without a width limit; follow the viewport instead.
        scroll.SizeChanged += (_, e) => grid.Width = Math.Max(minWidth, e.NewSize.Width);
        var card = Card(scroll, new Thickness(0));
        card.ClipToBounds = true;
        return card;
    }

    Control BuildDetails()
    {
        // Keep the path visible below the table; long verification details open on demand.
        detailSummary.TextWrapping = TextWrapping.NoWrap;
        detailSummary.TextTrimming = TextTrimming.CharacterEllipsis;
        detailReason.TextWrapping = TextWrapping.Wrap;
        var technicalBox = new Border
        {
            CornerRadius = new CornerRadius(Scale.ControlRadius), Padding = new Thickness(10, 8), BorderThickness = new Thickness(1),
            Child = Column(5, detailReason, Rule(), detailText)
        }.Res(Border.BackgroundProperty, "Card").Res(Border.BorderBrushProperty, "Stroke");
        technicalBox.IsVisible = false;

        var toggle = Action("詳細資料 ▾", () => { });
        toggle.Height = 26; toggle.Padding = new Thickness(10, 0);
        var toggleLabel = (TextBlock)toggle.Content!;
        toggle.Click += (_, _) => { technicalBox.IsVisible = !technicalBox.IsVisible; toggleLabel.Text = technicalBox.IsVisible ? "詳細資料 ▴" : "詳細資料 ▾"; };
        AutomationProperties.SetName(toggle, "顯示或隱藏路徑、憑證與技術細節");
        copy.IsEnabled = revealPathBtn.IsEnabled = false;

        var titleLead = Row(8, detailIconHost, detailTitle, detailAssessmentPill);
        var heading = Columns("*,Auto,Auto,Auto,Auto", titleLead, detailPill, toggle, revealPathBtn, copy);
        heading.ColumnSpacing = 8;
        foreach (var c in heading.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var footer = SubCard(Column(5, heading, detailSummary, technicalBox), new Thickness(12, 8));
        footer.Margin = new Thickness(0, 6, 0, 0);
        return footer;
    }

    async void CopyPathAsync()
    {
        if (TopLevel.GetTopLevel(View)?.Clipboard is { } clipboard && list.SelectedItem is RunningProgram item && item.Path.Length > 0) {
            await clipboard.SetTextAsync(item.Path);
            if (!disposed) count.Text = "已複製程式路徑：" + item.Path;
        }
    }

    void RevealSelectedPath()
    {
        if (list.SelectedItem is not RunningProgram item || item.Path.Length == 0) return;
        if (preview || !OperatingSystem.IsWindows()) { count.Text = "介面預覽模式不開啟系統檔案總管。"; return; }
        try
        {
            if (File.Exists(item.Path))
                Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { "/select," + item.Path }, UseShellExecute = true });
        }
        catch { }
    }

    void ShowEmpty(string title, string text)
    {
        empty.Child = EmptyState.Make(Icons.Apps, title, text); empty.IsVisible = true;
    }

    // ---------- sampling ----------

    async Task CaptureAsync()
    {
        if (!active || capturing || preview) return;
        var owner = session; var source = inventory; if (source == null) return;
        capturing = true; reverify.IsEnabled = false;
        var initialPending = true;
        try {
            Action<RunningProgram[]>? initial = Programs.Length == 0 ? rows => Dispatcher.UIThread.Post(() => {
                if (!initialPending || session != owner || inventory != source) return;
                Programs = rows; Render();
            }, DispatcherPriority.Normal) : null;
            var snapshot = await Task.Run(() => source.Capture(initial));
            if (session != owner) return;
            Programs = snapshot; ShowRateStatus(source.RateStatus); Render();
        } catch {
            if (session != owner) return;
            problem.Show("Warn", "無法更新進程列表，已保留上次結果。請按「重新整理」重試。");
        } finally {
            initialPending = false;
            if (session == owner) { capturing = false; reverify.IsEnabled = true; }
        }
    }

    /// The sampler's explanation is a footnote; only a failed or lost measurement is raised as a banner.
    void ShowRateStatus(string status)
    {
        var failed = status.Contains("系統管理員") || status.Contains("無法") || status.Contains("遺失") || status.Contains("停止");
        if (failed) problem.Show("Warn", status); else problem.Hide();
        rateNote.Text = failed ? "" : status; rateNote.IsVisible = !failed && status.Length > 0; ToolTip.SetTip(rateNote, status);
    }

    // ---------- rows ----------

    Control BuildRow(RunningProgram item)
    {
        TextBlock MetricCell(string text, bool highlight = false, string fallbackKey = "Ink")
        {
            var isMuted = text is "—" or "0.0 KB/s" or "0.0%";
            var key = highlight ? "Ink" : isMuted ? "Subtle" : fallbackKey;
            var cell = WithAlign(Label(text, Scale.Secondary, highlight ? FontWeight.SemiBold : FontWeight.Normal, key), HorizontalAlignment.Right);
            cell.VerticalAlignment = VerticalAlignment.Center;
            return cell;
        }

        var assessmentDot = new Border { Width = 7, Height = 7, CornerRadius = new CornerRadius(4), VerticalAlignment = VerticalAlignment.Center }
            .Res(Border.BackgroundProperty, item.Assessment.Tone == "Muted" ? "Idle" : item.Assessment.Tone);
        var assessmentLabel = Label(item.Assessment.Label, Scale.Secondary, FontWeight.SemiBold, item.Assessment.Tone);
        assessmentLabel.TextTrimming = TextTrimming.CharacterEllipsis;
        assessmentLabel.VerticalAlignment = VerticalAlignment.Center;
        var assessment = Columns("Auto,*", assessmentDot, assessmentLabel);
        assessment.ColumnSpacing = 7;
        assessment.ClipToBounds = true;

        var sigTone = item.SignatureTone;
        var sigSoft = sigTone switch { "Ok" => "OkSoft", "Error" => "ErrorSoft", "Warn" => "WarnSoft", _ => "IdleSoft" };
        var signature = Label(item.SignatureLabel, Scale.Caption, FontWeight.SemiBold, sigTone);
        signature.TextTrimming = TextTrimming.CharacterEllipsis;
        signature.VerticalAlignment = VerticalAlignment.Center;
        var signatureBadge = new Border
        {
            CornerRadius = new CornerRadius(99),
            Padding = new Thickness(7, 1),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            ClipToBounds = true,
            Child = signature
        }.Res(Border.BackgroundProperty, sigSoft);

        var hasDraft = vpnDraft != null && !item.GroupChild && item.Path.Length > 0 && vpnDraft.HasChange(item.Path);
        var programName = Label(item.Name + (item.Offline ? " · 未執行" : ""), Scale.Body, hasDraft ? FontWeight.SemiBold : FontWeight.Medium);
        programName.VerticalAlignment = VerticalAlignment.Center;

        // Subtle secondary cue: verified publisher or temporary-directory warning pill
        Control? subCue = null;
        if (ProcessInventory.IsTemporaryPath(item.Path))
        {
            subCue = new Border
            {
                CornerRadius = new CornerRadius(4), Padding = new Thickness(5, 1),
                HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center,
                Child = Label("暫存目錄", Scale.Footnote, FontWeight.SemiBold, "Warn")
            }.Res(Border.BackgroundProperty, "WarnSoft");
        }
        else if (item.Trust.Status == "valid" && item.Trust.Publisher.Length > 0)
        {
            var pub = Label("· " + item.Trust.Publisher, Scale.Caption, key: "Subtle");
            pub.HorizontalAlignment = HorizontalAlignment.Left;
            pub.VerticalAlignment = VerticalAlignment.Center;
            subCue = pub;
        }

        Control icon = new ProgramIconView(item.Path);
        var nameParts = new List<Control>();
        if (item.GroupCount > 1) nameParts.Add(GroupButton(item));
        nameParts.Add(icon);
        if (hasDraft)
        {
            var draftDot = new Border { Width = 6, Height = 6, CornerRadius = new CornerRadius(3), VerticalAlignment = VerticalAlignment.Center }
                .Res(Border.BackgroundProperty, "Accent");
            ToolTip.SetTip(draftDot, "外網規則已修改（尚未保存）");
            nameParts.Add(draftDot);
        }

        var nameTextCluster = subCue == null ? (Control)programName : Columns("Auto,*", programName, WithMargin(subCue, new Thickness(6, 0, 0, 0)));
        nameTextCluster.VerticalAlignment = VerticalAlignment.Center;

        Grid name;
        if (item.GroupCount > 1)
        {
            var groupBadge = new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(6, 1), VerticalAlignment = VerticalAlignment.Center,
                Child = Label(item.GroupCount.ToString(), Scale.Footnote, FontWeight.SemiBold, "Muted")
            }.Res(Border.BackgroundProperty, "IdleSoft");
            var cols = hasDraft ? "Auto,Auto,Auto,*,Auto" : "Auto,Auto,*,Auto";
            nameParts.Add(nameTextCluster);
            nameParts.Add(groupBadge);
            name = Columns(cols, nameParts.ToArray());
        }
        else
        {
            var cols = hasDraft ? "Auto,Auto,*" : "Auto,*";
            nameParts.Add(nameTextCluster);
            name = Columns(cols, nameParts.ToArray());
        }
        name.ColumnSpacing = 6;
        if (item.GroupChild) name.Margin = new Thickness(22, 0, 0, 0);

        var rxText = ProcessRate.Format(item.NetworkReceive);
        var txText = ProcessRate.Format(item.NetworkSend);
        var row = Columns(ProgramColumns,
            name,
            MetricCell(item.GroupCount > 1 || item.Offline ? "—" : item.Pid.ToString(), fallbackKey: "Muted"),
            MetricCell(rxText, highlight: item.NetworkReceive is > 0),
            MetricCell(txText, highlight: item.NetworkSend is > 0),
            MetricCell(item.CpuText, highlight: item.Cpu is >= 5.0),
            MetricCell(item.MemoryText),
            assessment,
            signatureBadge);
        if (vpnDraft != null) {
            foreach (var child in row.Children)
                if (Grid.GetColumn(child) > 0) Grid.SetColumn(child, Grid.GetColumn(child) + 2);
            AddVPNPermissionCells(row, item);
        }
        row.ColumnSpacing = 8; row.Margin = new Thickness(12, 1.5);
        ToolTip.SetTip(row, item.Path + "\n" + item.SignatureLabel + (item.Trust.Publisher.Length > 0 ? " · " + item.Trust.Publisher : "") + "\n" + item.Assessment.Reason + "\n磁碟讀取：" + item.DiskReadText + "\n網路接收：" + rxText + " · 發送：" + txText);
        AutomationProperties.SetName(row, $"{item.Name}，{(item.GroupCount > 1 ? item.GroupCount + " 個進程" : "PID " + item.Pid)}，{item.Assessment.Label}，下載 {rxText}，上傳 {txText}，{item.SignatureLabel}，{item.Trust.Publisher}，{item.Assessment.Reason}");
        return new Border { Child = row, BorderThickness = new Thickness(0, 0, 0, 1) }.Res(Border.BorderBrushProperty, "Line");
    }

    internal static string VPNFileName(string path) => path.Replace('\\', '/').Split('/')[^1];

    internal static bool VPNLocked(string path)
    {
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return true;
        if (VPNFileName(path).ToLowerInvariant() is "ipad-usb-easy.exe" or "suhang-usbnet.exe" or "usb-resource.exe" or "usb-link.desktop.exe" or "usblink.desktop.exe" or "suhang.desktop.exe")
            return true;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return windows.Length > 0 && path.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) &&
            (VPNFileName(path).ToLowerInvariant() is "smss.exe" or "csrss.exe" or "wininit.exe" or "services.exe" or "lsass.exe" or "winlogon.exe");
    }

    internal void SetVPNEditable(bool value)
    {
        if (vpnEditable == value) return;
        vpnEditable = value;
        Render(refreshPermissions: true);
    }

    void RefreshVPNFilters()
    {
        var allowCount = vpnDraft?.Rules.Count(r => r.Mode == "vpn-allow") ?? 0;
        var blockCount = vpnDraft?.Rules.Count(r => r.Mode == "block") ?? 0;
        var trafficCount = Programs.Count(p => p.NetworkReceive > 0 || p.NetworkSend > 0);

        foreach (var (mode, baseTitle, button, label) in vpnFilters) {
            var active = mode == vpnFilter;
            var suffix = mode switch
            {
                "vpn-allow" when allowCount > 0 => $" ({allowCount})",
                "block" when blockCount > 0 => $" ({blockCount})",
                "traffic" when trafficCount > 0 => $" ({trafficCount})",
                _ => ""
            };
            label.Text = baseTitle + suffix;
            label.FontWeight = active ? FontWeight.SemiBold : FontWeight.Medium;
            button.Res(Button.BackgroundProperty, active ? "PrimaryFill" : "Transparent");
            label.Res(TextBlock.ForegroundProperty, active ? "PrimaryInk" : "Muted");
        }
    }

    internal string VPNMode(string path) => vpnDraft?.Mode(path) ?? "";

    void AddVPNPermissionCells(Grid row, RunningProgram item)
    {
        var permission = VPNMode(item.Path);
        var title = permission switch { "direct" => "原網", "vpn-allow" => "允許聯網", "block" => "封鎖", _ => "首次聯外詢問" };
        if (VPNLocked(item.Path) || item.Pid is 0 or 4 && !item.Offline) {
            var lockedBadge = new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5),
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                Child = Label("鎖定", Scale.Footnote, FontWeight.SemiBold, "Subtle")
            }.Res(Border.BackgroundProperty, "IdleSoft");
            ToolTip.SetTip(lockedBadge, "核心或關鍵系統進程受保護，無法更改外網權限");
            Grid.SetColumn(lockedBadge, 1);
            Grid.SetColumnSpan(lockedBadge, 2);
            row.Children.Add(lockedBadge);
            return;
        }
        foreach (var (col, mode, text) in new[] { (1, "vpn-allow", "允許聯網"), (2, "block", "封鎖") }) {
            var box = new CheckBox {
                IsChecked = permission == mode,
                IsEnabled = vpnEditable && !item.GroupChild,
                MinWidth = 0,
                Padding = new Thickness(0),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            if (!item.GroupChild)
                box.Click += (_, _) => vpnChange?.Invoke(item.Path, box.IsChecked == true ? mode : "");
            ToolTip.SetTip(box, item.GroupChild ? $"繼承自 {item.Name}（{title}）" : text);
            AutomationProperties.SetName(box, item.Name + " · " + text);
            Grid.SetColumn(box, col);
            row.Children.Add(box);
        }
    }

    Button GroupButton(RunningProgram item)
    {
        var expanded = expandedPrograms.Contains(item.Path);
        var button = new Button
        {
            Content = Label(expanded ? "▾" : "▸", Scale.Caption, FontWeight.Bold, "Muted"),
            Width = 20, Height = 20, Padding = new Thickness(0), CornerRadius = new CornerRadius(6),
            BorderThickness = new Thickness(1), Cursor = new Cursor(StandardCursorType.Hand),
            HorizontalContentAlignment = HorizontalAlignment.Center, VerticalContentAlignment = VerticalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        }.Res(Button.BackgroundProperty, "Field").Res(Button.BorderBrushProperty, "Stroke");
        button.Click += (_, _) => {
            if (!expandedPrograms.Remove(item.Path)) expandedPrograms.Add(item.Path);
            Render();
        };
        AutomationProperties.SetName(button, (expanded ? "摺疊" : "展開") + item.Name + "的進程");
        return button;
    }

    internal static RunningProgram SummarizeGroup(IReadOnlyList<RunningProgram> programs)
    {
        // Use the lowest-confidence verdict if different images still share a path.
        var primary = programs.OrderBy(p => p.Assessment.Priority).ThenBy(p => p.Pid).First();
        double? Total(Func<RunningProgram, double?> value) =>
            programs.All(p => value(p).HasValue) ? programs.Sum(value) : null;
        return primary with {
            GroupCount = programs.Count,
            Cpu = Total(p => p.Cpu),
            Memory = programs.All(p => p.Memory.HasValue) ? programs.Sum(p => p.Memory) : null,
            DiskRead = Total(p => p.DiskRead),
            NetworkReceive = Total(p => p.NetworkReceive),
            NetworkSend = Total(p => p.NetworkSend)
        };
    }

    internal static RunningProgram[] Filter(IEnumerable<RunningProgram> source, string search, bool attention, string sort, bool descending)
    {
        var rows = source.Where(p => (!attention || p.Assessment.Attention) && p.Matches(search.Trim()));
        Func<RunningProgram, IComparable> key = sort switch {
            "name" => p => p.Name.ToUpperInvariant(), "pid" => p => p.Pid,
            "cpu" => p => p.Cpu ?? -1, "memory" => p => p.Memory ?? -1,
            "disk" => p => p.DiskRead ?? -1, "network" => p => p.Network ?? -1,
            "receive" => p => p.NetworkReceive ?? -1, "send" => p => p.NetworkSend ?? -1,
            "assessment" => p => p.Assessment.Priority,
            "trust" => p => p.Assessment.SignatureApplicable ? p.Trust.Priority : 5,
            "publisher" => p => p.Trust.Publisher.ToUpperInvariant(), "reason" => p => p.Assessment.Reason,
            _ => p => p.Assessment.Priority
        };
        return (descending ? rows.OrderByDescending(key) : rows.OrderBy(key)).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid).ToArray();
    }

    internal void Render(bool refreshPermissions = false)
    {
        if (disposed) return;
        RefreshVPNFilters();
        var selected = list.SelectedItem as RunningProgram;
        var filtered = Filter(Programs, search.Text ?? "", attention.IsChecked == true, sort, descending);
        if (vpnDraft != null && (vpnFilter is "vpn-allow" or "block"))
            filtered = filtered.Where(p => VPNMode(p.Path) == vpnFilter).ToArray();
        if (haveTraffic.IsChecked == true || vpnFilter == "traffic")
            filtered = filtered.Where(p => p.NetworkReceive > 0 || p.NetworkSend > 0).ToArray();
        var rows = filtered;
        if (grouped.IsChecked == true)
        {
            var groups = filtered.Where(p => p.Path.Length > 0)
                .GroupBy(p => p.Path, StringComparer.OrdinalIgnoreCase)
                .Where(g => g.Skip(1).Any())
                .ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);
            var summaries = filtered.Where(p => !groups.ContainsKey(p.Path)).Concat(groups.Values.Select(SummarizeGroup));
            rows = Filter(summaries, "", false, sort, descending)
                .SelectMany(p => p.GroupCount > 1 && expandedPrograms.Contains(p.Path)
                    ? new[] { p }.Concat(groups[p.Path].Select(child => child with { GroupChild = true }))
                    : new[] { p })
                .ToArray();
            expandedPrograms.IntersectWith(Programs.Select(p => p.Path));
        }
        if (vpnDraft != null && haveTraffic.IsChecked != true && vpnFilter != "traffic" && attention.IsChecked != true) {
            var running = Programs.Select(p => p.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var offline = vpnDraft.Rules.Where(r => !running.Contains(r.Path) && (vpnFilter == "" || vpnFilter == r.Mode))
                .Select(r => new RunningProgram(0, 0, VPNFileName(r.Path), r.Path, "", null, null,
                    new ProcessTrust("unknown", "尚未驗證")) { Offline = true });
            rows = rows.Concat(Filter(offline, search.Text ?? "", false, "name", false)).ToArray();
        }
        // Replacing the source resets the scroll position: skip it when nothing visible changed and restore it otherwise.
        if (refreshPermissions || list.ItemsSource is not RunningProgram[] shown || !shown.SequenceEqual(rows)) {
            var scroller = list.Scroll as ScrollViewer; var offset = scroller?.Offset ?? default;
            list.ItemsSource = rows;
            if (scroller != null && offset.Y > 0) Dispatcher.UIThread.Post(() => scroller.Offset = offset, DispatcherPriority.Loaded);
        }
        list.SelectedItem = selected == null ? null : rows.FirstOrDefault(p => selected.GroupCount > 1
            ? p.GroupCount > 1 && p.Path.Equals(selected.Path, StringComparison.OrdinalIgnoreCase)
            : p.GroupCount == 0 && p.Pid == selected.Pid && p.Started == selected.Started && (!p.Offline || p.Path.Equals(selected.Path, StringComparison.OrdinalIgnoreCase)));
        foreach (var (key, label) in headings) {
            var title = label.Text!.TrimEnd(' ', '↑', '↓');
            label.Text = title + (key == sort ? descending ? " ↓" : " ↑" : "");
            label.Res(TextBlock.ForegroundProperty, key == sort ? "Ink" : "Muted");
        }
        var validCount = Programs.Count(p => p.Trust.Status == "valid");
        var needAttention = Programs.Count(p => p.Assessment.Attention);
        attention.Content = needAttention > 0 ? $"只看需注意項 ({needAttention})" : "只看需注意項";
        postureValidBadge.Text = $"簽章有效 {validCount}";
        postureWarnBadge.Text = $"需注意 {needAttention}";
        var draftCount = vpnDraft?.Count ?? 0;
        postureDraftPill.IsVisible = draftCount > 0;
        if (draftCount > 0) postureDraftBadge.Text = $"待保存規則 {draftCount}";

        empty.IsVisible = rows.Length == 0;
        if (rows.Length == 0) {
            if (Programs.Length == 0) ShowEmpty("正在讀取執行中的程式…", "第一次讀取會先列出程式，簽章稍後陸續驗證。");
            else { empty.Child = EmptyState.Make(Icons.Search, "沒有符合條件的程式", "請調整搜尋文字、切換篩選標籤，或取消「只看需注意項」。", Action("清除所有篩選", () => { search.Text = ""; attention.IsChecked = false; vpnFilter = ""; RefreshVPNFilters(); Render(); })); }
        }
        var pending = Programs.Count(p => p.Trust.Status == "pending");
        count.Text = preview ? "介面預覽 · 範例資料，不代表實際 Windows 進程或憑證狀態" :
            $"顯示 {rows.Length} / {Programs.Length} 個程式 · {validCount} 個簽章有效 · {needAttention} 個需注意" + (pending > 0 ? $" · {pending} 個等待驗證" : "") + $" · 更新於 {DateTime.Now:HH:mm:ss}";
        RenderDetails();
    }

    void RenderDetails()
    {
        if (list.SelectedItem is not RunningProgram item) {
            detailScroll.IsVisible = false;
            detailTitle.Text = "選擇程式以查看簽章與憑證"; detailPill.IsVisible = false; detailAssessmentPill.IsVisible = false;
            detailIconHost.Child = null;
            detailReason.Text = detailText.Text = detailSummary.Text = ""; copy.IsEnabled = revealPathBtn.IsEnabled = false; return;
        }
        detailScroll.IsVisible = true;
        var trust = item.Trust;
        var hasPath = item.Path.Length > 0;
        copy.IsEnabled = hasPath;
        revealPathBtn.IsEnabled = hasPath && (OperatingSystem.IsWindows() || preview);
        detailIconHost.Child = new ProgramIconView(item.Path);
        detailTitle.Text = item.GroupCount > 1 ? $"{item.Name} · {item.GroupCount} 個進程" : item.Offline ? $"{item.Name} · 未執行" : $"{item.Name} · PID {item.Pid}";
        detailPill.IsVisible = true; detailPill.Set(item.SignatureTone == "Muted" ? "Idle" : item.SignatureTone, item.SignatureLabel);
        detailAssessmentPill.IsVisible = true; detailAssessmentPill.Set(item.Assessment.Tone == "Muted" ? "Idle" : item.Assessment.Tone, item.Assessment.Label);
        detailReason.Text = item.Assessment.Label + "：" + item.Assessment.Reason; detailReason.Res(TextBlock.ForegroundProperty, item.Assessment.Tone == "Muted" ? "Ink" : item.Assessment.Tone);
        var publisher = trust.Publisher.Length > 0 ? (trust.Status == "valid" ? "已驗證簽署者：" : "聲稱的簽署者：") + trust.Publisher : "";
        var vpnNote = vpnDraft != null && hasPath && !VPNLocked(item.Path)
            ? " · 外網規則：" + (VPNMode(item.Path) switch { "vpn-allow" => "允許經 USB 代理聯網", "block" => "已封鎖外網", _ => "首次聯外彈窗詢問" })
            : "";
        detailSummary.Text = (hasPath ? item.Path : "核心或受保護進程（無一般使用者模式 EXE 路徑）") + (publisher.Length > 0 ? "  ·  " + publisher : "") + vpnNote;
        ToolTip.SetTip(detailSummary, detailSummary.Text);
        var lines = new List<string> { "即時 I/O：磁碟讀取 " + item.DiskReadText + " · 網路接收 " + ProcessRate.Format(item.NetworkReceive) + " · 網路發送 " + ProcessRate.Format(item.NetworkSend) };
        if(item.Shape is { } shape) lines.Add($"系統快照：名稱 {shape.Name} · 父 PID {shape.ParentPid} · 執行緒 {shape.Threads} · 工作階段 {shape.Session?.ToString() ?? "未知"}");
        if(trust.WindowsProtected is bool wrp) lines.Add("Windows Resource Protection："+(wrp?"列為保護檔案，尚不代表內容完整":"未列為保護檔案，不代表不安全"));
        if(trust.ClaimedCompany!="")lines.Add("檔案聲稱的公司（可偽造）："+trust.ClaimedCompany);
        if(trust.ClaimedOriginalName!="")lines.Add("檔案聲稱的原始名稱（可偽造）："+trust.ClaimedOriginalName);
        if (trust.Subject.Length > 0) lines.Add("憑證主體：" + trust.Subject);
        if (trust.Issuer.Length > 0) lines.Add("憑證簽發者：" + trust.Issuer);
        if (trust.NotBefore.Length > 0) lines.Add("憑證有效期間：" + DisplayDate(trust.NotBefore) + " — " + DisplayDate(trust.NotAfter));
        if (trust.Timestamped) lines.Add(trust.Status == "valid" ? "時間戳記：Windows 已接受時間戳記簽章" : "時間戳記：存在，尚未通過整體驗證");
        if (trust.Thumbprint.Length > 0) lines.Add("憑證指紋（SHA-1）：" + trust.Thumbprint);
        if (trust.Source.Length > 0) lines.Add("簽章來源：" + trust.Source);
        if (trust.Hash.Length > 0) lines.Add("程式 SHA-256：" + trust.Hash);
        if (trust.CheckedAt.Length > 0) lines.Add("驗證時間：" + DisplayDate(trust.CheckedAt));
        if (trust.Code.Length > 0) lines.Add("Windows 驗證代碼（供技術支援）：" + trust.Code);
        detailText.Text = string.Join("\n", lines);
    }
    static string DisplayDate(string value) => DateTimeOffset.TryParse(value, out var time) ? time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz") : value;

    // ---------- previews ----------

    internal void SeedPreview()
    {
        var valid = ProcessTrust.FromCode(0) with {
            VerifiedMicrosoft=true, Publisher = "Microsoft Windows", Subject = "CN=Microsoft Windows, O=Microsoft Corporation", Issuer = "Microsoft Windows Production PCA",
            NotBefore = "2024-01-01T00:00:00Z", NotAfter = "2026-01-01T00:00:00Z", Source = "系統目錄簽章（SHA256）",
            Timestamped = true, CheckedAt = "2026-10-10T10:00:00Z", Thumbprint = new string('A', 40), Hash = new string('B', 64)
        };
        Programs = [
            new(1840, 1, "explorer.exe", @"C:\Windows\explorer.exe", "a", 0.4, 164 * 1048576, valid, 2.5*1048576, 128*1024, 32*1024),
            new(6124, 2, "Browser.exe", @"C:\Program Files\Example\Browser.exe", "b", 7.8, 820 * 1048576, valid with { Publisher = "Example Software", VerifiedMicrosoft=false }, 32*1024, 4*1048576, 256*1024),
            new(7312, 3, "UpdateHelper.exe", @"C:\Users\Example\AppData\Local\Temp\UpdateHelper.exe", "c", 1.2, 26 * 1048576, ProcessTrust.FromCode(0x80096010) with { Publisher = "Unknown publisher" }),
            new(4216, 4, "Tool.exe", @"C:\Tools\Tool.exe", "d", 0, 18 * 1048576, ProcessTrust.FromCode(0x800B0100)),
            new(8756, 5, "Legacy.exe", @"C:\Programs\Legacy.exe", "e", 0, 32 * 1048576, ProcessTrust.FromCode(0x800B0109) with { Publisher = "Example issuer" }),
            new(8880, 6, "Protected.exe", "", "", null, null, new("unverified", "受保護程序，無法讀取程式路徑。")),
            new(1200, 7, "Service.exe", @"C:\Windows\System32\Service.exe", "f", 0, 8 * 1048576, new("pending", "正在背景驗證。")),
            new(4,-4,"System","","",0.2,80*1048576,new("unverified","核心進程不適用一般 EXE 簽章。"),512*1024,0,0,new(4,0,210,0,"System")),
            new(120,8,"Registry","","",0,30*1048576,new("unverified","沒有一般 EXE。"),0,0,0,new(120,4,0,0,"Registry"))
        ];
        // Two synthetic shell icons, so previews show both an icon and the generic fallback.
        ProgramIcons.Put(@"C:\Windows\explorer.exe", PreviewIcon(0xFF3B82F6, 0xFFF59E0B));
        ProgramIcons.Put(@"C:\Program Files\Example\Browser.exe", PreviewIcon(0xFF10B981, 0xFF6366F1));
        Render(); list.SelectedItem = Programs[2];
    }

    /// A synthetic two-colour shell icon for previews and tests.
    internal static Bitmap PreviewIcon(uint top, uint bottom)
    {
        var bitmap = new WriteableBitmap(new PixelSize(32, 32), new Vector(96, 96), Avalonia.Platform.PixelFormat.Bgra8888, Avalonia.Platform.AlphaFormat.Premul);
        using var buffer = bitmap.Lock();
        for (var y = 0; y < 32; y++)
            for (var x = 0; x < 32; x++) {
                var inside = (x - 15.5) * (x - 15.5) + (y - 15.5) * (y - 15.5) <= 15 * 15;
                var color = inside ? y < 16 ? top : bottom : 0u;
                System.Runtime.InteropServices.Marshal.WriteInt32(buffer.Address + y * buffer.RowBytes + x * 4, (int)color);
            }
        return bitmap;
    }
}
