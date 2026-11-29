using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using Suhang.Desktop.DiskUsage;
using static Suhang.Desktop.TreemapView;

namespace Suhang.Desktop;

/// The current folder as a ranked table (TreeSize/WizTree-style):
/// - Scope.Children: immediate subfolders and files with share bars
/// - Scope.LargestFiles: largest individual files anywhere beneath the current folder
/// - Scope.Extensions: ranked file extension breakdown (.mp4, .zip, .pak, 無副檔名...) including folded small files
internal sealed class DiskListView : Border
{
    public event Action<DiskNode?>? SelectionChanged;
    public event Action<DiskNode>? Opened;
    public event Action<DiskNode>? CollectToggled;
    public event Action<DiskNode, Point>? MenuRequested;
    public event Action<ExtensionStat?>? ExtensionSelected;
    public event Action<ExtensionStat>? ExtensionFilterToggled;
    public event Action<ExtensionStat>? ExtensionDrillDown;

    public enum Scope { Children, LargestFiles, Extensions }
    public enum Sort { Size, Name, Count, Modified }
    const int MaxRows = 300, MaxFiles = 200;
    const string NodeColumns = "30,*,150,84,60,78,88,32";
    const string ExtColumns = "26,*,124,80,52,64,76,78,30";

    readonly StackPanel rows = new();
    readonly ScrollViewer scroller;
    readonly Border headerBar;
    readonly List<(DiskNode Node, Border Row)> built = new();
    readonly List<(ExtensionStat Stat, Border Row)> builtExt = new();
    readonly TextBlock footer = Label("", Scale.Secondary, key: "Subtle");
    DiskNode? root;
    Scope scope = Scope.Children;
    bool byAge;
    Sort sort = Sort.Size; bool descending = true;
    Func<DiskNode, bool>? dimmed;
    DiskFilter? activeFilter;
    IReadOnlySet<string> marked = new HashSet<string>();
    IReadOnlySet<string> activeExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public DiskNode? Selected { get; private set; }
    public ExtensionStat? SelectedExtension { get; private set; }
    internal int RowCount => scope == Scope.Extensions ? builtExt.Count : built.Count;
    internal Scope CurrentScope => scope;

    public Func<DiskNode, bool>? Dimmed { get => dimmed; set { dimmed = value; foreach (var (n, r) in built) r.Opacity = Dim(n) ? .35 : 1; } }
    public DiskFilter? Filter { get => activeFilter; set { if (ReferenceEquals(activeFilter, value)) return; activeFilter = value; if (scope == Scope.LargestFiles) Rebuild(); } }
    public bool ColorByAge { get => byAge; set { if (byAge == value) return; byAge = value; Rebuild(); } }
    public IReadOnlySet<string> Marked { get => marked; set { marked = value; if (scope != Scope.Extensions) Rebuild(); } }
    public IReadOnlySet<string> ActiveExtensions { get => activeExtensions; set { activeExtensions = value; if (scope == Scope.Extensions) Rebuild(); } }
    bool IsMarked(DiskNode n) { if (marked.Count == 0) return false; for (var x = n; x != null; x = x.Parent) if (marked.Contains(x.FullPath)) return true; return false; }

    public DiskListView()
    {
        headerBar = new Border { BorderThickness = new Thickness(0, 0, 0, 1) }
            .Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "LineStrong");
        footer.Margin = new Thickness(16, 12, 0, 6);
        scroller = new ScrollViewer { Content = new StackPanel { Children = { rows, footer } }, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Padding = new Thickness(6, 4, 6, 6) };
        Child = new Grid { RowDefinitions = new RowDefinitions("Auto,*"), Children = { headerBar, scroller } };
        Grid.SetRow(scroller, 1);
        ActualThemeVariantChanged += (_, _) => Rebuild();
    }

    public void SetView(DiskNode? view, bool largestFiles) => SetView(view, largestFiles ? Scope.LargestFiles : Scope.Children);

    public void SetView(DiskNode? view, Scope nextScope)
    {
        var reset = !ReferenceEquals(view, root) && (view == null || root == null || view.FullPath != root.FullPath) || nextScope != scope;
        root = view; scope = nextScope;
        if (scope != Scope.Extensions) SelectedExtension = null;
        Rebuild();
        if (reset) scroller.Offset = default;
    }

    public void Select(DiskNode? node)
    {
        Selected = node is { Kind: NodeKind.File or NodeKind.Directory } ? node : null;
        if (Selected != null) SelectedExtension = null;
        foreach (var (n, r) in built) Paint(r, n, false);
        SelectionChanged?.Invoke(Selected);
    }

    public void SelectExtension(ExtensionStat? stat)
    {
        SelectedExtension = stat;
        foreach (var (s, r) in builtExt) PaintExt(r, s, false);
        ExtensionSelected?.Invoke(SelectedExtension);
    }

    bool Dim(DiskNode n) => scope != Scope.LargestFiles && dimmed is { } f && f(n);
    bool IsSelected(DiskNode n) => Selected != null && n.Kind != NodeKind.Aggregate && n.FullPath == Selected.FullPath;
    bool IsExtSelected(ExtensionStat s) => SelectedExtension != null && string.Equals(s.Extension, SelectedExtension.Extension, StringComparison.OrdinalIgnoreCase);

    // ---------- header ----------

    Grid BuildHeader()
    {
        var extMode = scope == Scope.Extensions;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions(extMode ? ExtColumns : NodeColumns), Margin = new Thickness(12, 7, 20, 7), ColumnSpacing = extMode ? 10 : 12 };
        void Add(int col, string text, Sort? by, bool right = false)
        {
            var arrow = by == sort ? (descending ? " ↓" : " ↑") : "";
            Control c = Label(text + arrow, Scale.Caption, FontWeight.SemiBold, by == sort ? "Ink" : "Muted");
            if (by is { } s)
            {
                var b = new Button { Content = c, Padding = new Thickness(4, 2), Background = Brushes.Transparent, BorderThickness = new Thickness(0), Cursor = new Cursor(StandardCursorType.Hand), HorizontalAlignment = right ? HorizontalAlignment.Right : HorizontalAlignment.Left };
                b.Click += (_, _) => { if (sort == s) descending = !descending; else { sort = s; descending = s != Sort.Name; } Rebuild(); };
                c = b;
            }
            else { c.HorizontalAlignment = right ? HorizontalAlignment.Right : HorizontalAlignment.Left; c.Margin = new Thickness(4, 2); }
            c.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(c, col); g.Children.Add(c);
        }
        if (extMode)
        {
            Add(1, "副檔名 / 類型", Sort.Name);
            Add(2, "空間占用比例", null);
            Add(3, "總大小", Sort.Size, true);
            Add(4, "占比", null, true);
            Add(5, "檔案數", Sort.Count, true);
            Add(6, "平均大小", null, true);
            Add(7, "最近修改", Sort.Modified, true);
        }
        else
        {
            Add(1, "名稱", Sort.Name);
            Add(2, "占用比例", null);
            Add(3, "大小", Sort.Size, true);
            Add(4, "占比", null, true);
            Add(5, "檔案", Sort.Count, true);
            Add(6, "最近修改", Sort.Modified, true);
        }
        return g;
    }

    // ---------- rebuild ----------

    void Rebuild()
    {
        headerBar.Child = BuildHeader();
        rows.Children.Clear(); built.Clear(); builtExt.Clear(); footer.Text = "";
        if (root == null) return;

        if (scope == Scope.Extensions)
        {
            var stats = ExtensionSummary.Build(root);
            IEnumerable<ExtensionStat> ordered = sort switch
            {
                Sort.Name => descending ? stats.OrderByDescending(s => s.DisplayName, StringComparer.OrdinalIgnoreCase) : stats.OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase),
                Sort.Count => descending ? stats.OrderByDescending(s => s.FileCount).ThenByDescending(s => s.Size) : stats.OrderBy(s => s.FileCount).ThenBy(s => s.Size),
                Sort.Modified => descending ? stats.OrderByDescending(s => s.LastWriteUtc) : stats.OrderBy(s => s.LastWriteUtc),
                _ => descending ? stats.OrderByDescending(s => s.Size) : stats.OrderBy(s => s.Size),
            };
            var maxSize = stats.Count == 0 ? 1 : Math.Max(1, stats.Max(s => s.Size));
            var shownStats = ordered.Take(MaxRows).ToArray();
            foreach (var s in shownStats)
            {
                var r = BuildExtensionRow(s, maxSize);
                builtExt.Add((s, r));
                rows.Children.Add(r);
            }
            var folderTitle = root.Name == "" ? root.FullPath : root.Name;
            footer.Text = stats.Count == 0
                ? "這個位置沒有檔案。"
                : $"共統計 {DiskText.Count(stats.Count)} 種副檔名（含已合併計算的小檔案） · 雙擊任一行可列出該副檔名的最大檔案";
            return;
        }

        List<DiskNode> items; long hidden = 0;
        var largest = scope == Scope.LargestFiles;
        lock (root.Gate)
        {
            if (largest) items = LargestFiles(root, MaxFiles, activeFilter);
            else { items = root.Children.Where(c => c.Size > 0).ToList(); hidden = Math.Max(0, items.Count - MaxRows); }
        }
        IEnumerable<DiskNode> sorted = sort switch {
            Sort.Name => descending ? items.OrderByDescending(n => DiskText.Name(n), StringComparer.CurrentCultureIgnoreCase) : items.OrderBy(n => DiskText.Name(n), StringComparer.CurrentCultureIgnoreCase),
            Sort.Count => descending ? items.OrderByDescending(n => n.FileCount).ThenByDescending(n => n.Size) : items.OrderBy(n => n.FileCount).ThenBy(n => n.Size),
            Sort.Modified => descending ? items.OrderByDescending(n => n.LastWriteUtc) : items.OrderBy(n => n.LastWriteUtc),
            _ => descending ? items.OrderByDescending(n => n.Size) : items.OrderBy(n => n.Size),
        };
        var max = items.Count == 0 ? 1 : Math.Max(1, items.Max(n => n.Size));
        foreach (var n in sorted.Take(MaxRows)) { var r = BuildRow(n, max, largest); built.Add((n, r)); rows.Children.Add(r); }
        var folderLabel = root.Name == "" ? root.FullPath : root.Name;
        footer.Text = items.Count == 0
            ? (largest
                ? (activeFilter != null ? "符合篩選條件的檔案皆為已合併計算的小檔案（未逐一展開），可至所在資料夾查看。" : "這個位置沒有個別列出的檔案。")
                : "這個位置沒有檔案。")
            : largest
                ? (activeFilter != null
                    ? $"列出 {folderLabel} 之下符合篩選條件最大的 {DiskText.Count(items.Count)} 個檔案"
                    : $"列出 {folderLabel} 之下最大的 {DiskText.Count(items.Count)} 個檔案（小檔案已合併計算，不逐一列出）")
                : hidden > 0 ? "另有 " + DiskText.Count(hidden) + " 個較小的項目未列出" : "";
    }

    static List<DiskNode> LargestFiles(DiskNode from, int count, DiskFilter? match = null)
    {
        var heap = new PriorityQueue<DiskNode, long>();
        var stack = new Stack<DiskNode>(); stack.Push(from);
        while (stack.TryPop(out var n))
            foreach (var c in n.Children)
                if (c.Kind == NodeKind.Directory) stack.Push(c);
                else if (c.Kind == NodeKind.File && c.Size > 0 && (match == null || match.Matches(c)))
                {
                    if (heap.Count < count) heap.Enqueue(c, c.Size);
                    else if (heap.TryPeek(out _, out var least) && c.Size > least) heap.EnqueueDequeue(c, c.Size);
                }
        var list = new List<DiskNode>(heap.Count);
        while (heap.TryDequeue(out var n, out _)) list.Add(n);
        list.Reverse(); return list;
    }

    Border BuildExtensionRow(ExtensionStat s, long max)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions(ExtColumns), ColumnSpacing = 10 };
        var hue = "Cat" + s.Category;
        var filtered = s.Filterable && activeExtensions.Contains(s.FilterToken);

        var swatch = new Border { Width = 11, Height = 11, CornerRadius = new CornerRadius(3.5), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
            .Res(Border.BackgroundProperty, hue);

        var extText = Label(s.DisplayName, Scale.Body, FontWeight.SemiBold, filtered ? "Accent" : "Ink");
        if (s.Extension.StartsWith('.')) extText.FontFamily = new FontFamily(Palette.MonoStack);
        var extBadge = new Border
        {
            CornerRadius = new CornerRadius(6), Padding = new Thickness(7, 2), BorderThickness = new Thickness(1),
            Child = extText
        }.Res(Border.BackgroundProperty, filtered ? "AccentSoft" : "Field")
         .Res(Border.BorderBrushProperty, filtered ? "Accent" : "Stroke");
        var catTag = Label(DiskText.Category(s.Category), Scale.Caption, key: "Muted");
        var nameCell = Row(8, extBadge, catTag);
        nameCell.VerticalAlignment = VerticalAlignment.Center;

        var share = Math.Clamp(s.Size / (double)max, 0, 1);
        var fill = new Border { CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Left }
            .Res(Border.BackgroundProperty, hue);
        var track = new Border { Height = 8, CornerRadius = new CornerRadius(4), Child = fill, ClipToBounds = true, VerticalAlignment = VerticalAlignment.Center }
            .Res(Border.BackgroundProperty, "IdleSoft");
        track.SizeChanged += (_, e) => fill.Width = Math.Max(share > 0 ? 3 : 0, e.NewSize.Width * share);

        TextBlock Right(string text, string key = "Muted") { var t = Label(text, Scale.Secondary, key: key); t.HorizontalAlignment = HorizontalAlignment.Right; t.VerticalAlignment = VerticalAlignment.Center; return t; }
        var size = Right(DiskText.Size(s.Size), "Ink"); size.FontWeight = FontWeight.SemiBold;

        Control filterCell = Gap();
        if (s.Filterable)
        {
            var filterBtn = IconButton(filtered ? Icons.Check : Icons.Search, filtered ? $"取消篩選 {s.DisplayName}" : $"只突顯 {s.DisplayName} 檔案", () => ExtensionFilterToggled?.Invoke(s));
            filterBtn.Width = filterBtn.Height = 26;
            if (filtered) filterBtn.Res(Button.BackgroundProperty, "AccentSoft");
            filterCell = filterBtn;
        }

        var cells = new Control[]
        {
            swatch,
            nameCell,
            track,
            size,
            Right(root is { Size: > 0 } ? DiskText.Percent(s.Size, root.Size) : "—"),
            Right(DiskText.Count(s.FileCount)),
            Right(DiskText.Size(s.AverageSize)),
            Right(DiskText.Ago(s.LastWriteUtc)),
            filterCell
        };
        for (var i = 0; i < cells.Length; i++) { Grid.SetColumn(cells[i], i); g.Children.Add(cells[i]); }

        var row = new Border { Child = g, Padding = new Thickness(6, 6, 8, 6), CornerRadius = new CornerRadius(Scale.ControlRadius), Cursor = new Cursor(StandardCursorType.Hand) };
        PaintExt(row, s, false);
        row.PointerEntered += (_, _) => PaintExt(row, s, true);
        row.PointerExited += (_, _) => PaintExt(row, s, false);
        row.PointerPressed += (_, e) =>
        {
            if (e.Source is Control src && src.GetVisualAncestors().Prepend(src).OfType<Button>().Any()) return;
            var pt = e.GetCurrentPoint(row);
            if (!pt.Properties.IsLeftButtonPressed) return;
            if (e.ClickCount >= 2 && s.Filterable) { ExtensionDrillDown?.Invoke(s); e.Handled = true; return; }
            SelectExtension(s);
            e.Handled = true;
        };
        ToolTip.SetTip(row, s.Filterable ? $"單擊查看 {s.DisplayName} 詳情與最大檔案 · 雙擊列出全部 {s.DisplayName} 檔案" : s.DisplayName);
        return row;
    }

    Border BuildRow(DiskNode n, long max, bool largest)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions(NodeColumns), ColumnSpacing = 12 };
        var hue = "Cat" + n.Category;
        var inBag = IsMarked(n);
        Control icon = n.Kind switch {
            NodeKind.Directory => Icons.Make(Icons.Folder, 17, hue),
            NodeKind.Aggregate => new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3), BorderThickness = new Thickness(1) }.Res(Border.BorderBrushProperty, "StrokeStrong"),
            _ => new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3) }.Res(Border.BackgroundProperty, hue),
        };
        if (byAge && n.Kind != NodeKind.Aggregate)
        {
            icon = n.Kind == NodeKind.Directory ? Icons.Make(Icons.Folder, 17, "Muted") : new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3), Background = AgeBrush(n) };
        }
        icon.HorizontalAlignment = HorizontalAlignment.Center; icon.VerticalAlignment = VerticalAlignment.Center;

        var name = Label(DiskText.Name(n), Scale.Body, n.Kind == NodeKind.Directory ? FontWeight.SemiBold : FontWeight.Normal, inBag ? "Error" : n.Kind == NodeKind.Aggregate ? "Muted" : "Ink");
        Control nameLine = inBag
            ? Row(6, name, new Border { CornerRadius = new CornerRadius(99), Padding = new Thickness(6, 1), Child = Label("待清理", Scale.Footnote, FontWeight.SemiBold, "Error") }.Res(Border.BackgroundProperty, "ErrorSoft"))
            : name;
        Control nameCell = nameLine;
        if (largest && root != null && n.Parent != null)
        {
            var rel = Path.GetRelativePath(root.FullPath, n.Parent.FullPath);
            nameCell = Column(2, nameLine, Label(rel == "." ? "（此資料夾）" : rel, Scale.Caption, key: "Subtle"));
        }
        nameCell.VerticalAlignment = VerticalAlignment.Center;

        var share = Math.Clamp(n.Size / (double)max, 0, 1);
        var fill = new Border { CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Left };
        if (inBag) fill.Res(Border.BackgroundProperty, "Error");
        else if (byAge) fill.Background = AgeBrush(n);
        else fill.Res(Border.BackgroundProperty, n.Kind == NodeKind.Aggregate ? "StrokeStrong" : hue);
        var track = new Border { Height = 8, CornerRadius = new CornerRadius(4), Child = fill, ClipToBounds = true, VerticalAlignment = VerticalAlignment.Center }.Res(Border.BackgroundProperty, "IdleSoft");
        track.SizeChanged += (_, e) => fill.Width = Math.Max(share > 0 ? 3 : 0, e.NewSize.Width * share);

        TextBlock Right(string s, string key = "Muted") { var t = Label(s, Scale.Secondary, key: key); t.HorizontalAlignment = HorizontalAlignment.Right; t.VerticalAlignment = VerticalAlignment.Center; return t; }
        var size = Right(DiskText.Size(n.Size), "Ink"); size.FontWeight = FontWeight.SemiBold;

        Control collectCell = Gap();
        if (n.Kind is NodeKind.File or NodeKind.Directory && n.Parent != null)
        {
            var collectBtn = IconButton(inBag ? Icons.Check : Icons.Plus, inBag ? "從待清理移除" : "加入待清理清單", () => CollectToggled?.Invoke(n));
            collectBtn.Width = collectBtn.Height = 26;
            if (inBag) collectBtn.Res(Button.BackgroundProperty, "ErrorSoft");
            collectCell = collectBtn;
        }

        var cells = new Control[] { icon, nameCell, track, size, Right(root is { Size: > 0 } ? DiskText.Percent(n.Size, root.Size) : "—"),
            Right(n.Kind == NodeKind.File ? "—" : DiskText.Count(n.FileCount)), Right(DiskText.Ago(n.LastWriteUtc)), collectCell };
        for (var i = 0; i < cells.Length; i++) { Grid.SetColumn(cells[i], i); g.Children.Add(cells[i]); }

        var row = new Border { Child = g, Padding = new Thickness(6, largest ? 5 : 6, 8, largest ? 5 : 6), CornerRadius = new CornerRadius(Scale.ControlRadius), Background = Brushes.Transparent, Opacity = Dim(n) ? .35 : 1 };
        Paint(row, n, false);
        row.PointerEntered += (_, _) => Paint(row, n, true);
        row.PointerExited += (_, _) => Paint(row, n, false);
        row.PointerPressed += (_, e) => {
            if (e.Source is Control src && src.GetVisualAncestors().Prepend(src).OfType<Button>().Any()) return;
            var pt = e.GetCurrentPoint(row);
            if (pt.Properties.IsRightButtonPressed) { if (n.Kind is NodeKind.File or NodeKind.Directory) { Select(n); MenuRequested?.Invoke(n, e.GetPosition(this)); } e.Handled = true; return; }
            if (!pt.Properties.IsLeftButtonPressed) return;
            if (e.KeyModifiers.HasFlag(KeyModifiers.Control) && n.Kind is NodeKind.File or NodeKind.Directory) { CollectToggled?.Invoke(n); e.Handled = true; return; }
            if (e.ClickCount >= 2 && n.Kind == NodeKind.Directory) { Opened?.Invoke(n); e.Handled = true; return; }
            Select(n.Kind == NodeKind.Aggregate ? null : n); e.Handled = true;
        };
        row.Cursor = n.Kind == NodeKind.Directory ? new Cursor(StandardCursorType.Hand) : Cursor.Default;
        return row;
    }

    void Paint(Border row, DiskNode n, bool hover)
    {
        var key = IsSelected(n) ? "AccentSoft" : hover ? "HoverTint" : null;
        row.Res(BackgroundProperty, key ?? "Transparent");
    }

    void PaintExt(Border row, ExtensionStat s, bool hover)
    {
        var key = IsExtSelected(s) ? "AccentSoft" : hover ? "HoverTint" : null;
        row.Res(BackgroundProperty, key ?? "Transparent");
    }

    IBrush AgeBrush(DiskNode n)
    {
        Color C(string key) => this.TryFindResource(key, ActualThemeVariant, out var v) && v is SolidColorBrush b ? b.Color : Colors.Gray;
        return new SolidColorBrush(Mix(C("AgeNew"), C("AgeOld"), Math.Clamp((DateTime.UtcNow - n.LastWriteUtc).TotalDays / 540, 0, 1)));
    }
}
