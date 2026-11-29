using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Suhang.Desktop.DiskUsage;
using static Suhang.Desktop.TreemapView;

namespace Suhang.Desktop;

/// Rings around the current folder (DaisyDisk-style): each ring is one level deeper, each slice's angle is its share of
/// its parent. Geometry comes from `SunburstLayout`; slices are matched by key across layouts, so zooming in makes the
/// chosen folder's children sweep inward to fill the first ring. The center disc names the hovered item, or the folder.
internal sealed class SunburstView : Control
{
    sealed class Item
    {
        public SunburstCell Cell = null!;
        public Arc From, To, Current;
        public double Start, Appear = 1, Hover, Dim;
        public bool Gone;
        public FormattedText? Title, Detail;
        public double LabelAt = .5; // where along the slice (0..1 of its sweep) the label sits
    }
    record struct Arc(double Start, double Sweep, double Inner, double Outer)
    {
        public static Arc Lerp(Arc a, Arc b, double t) => new(a.Start + (b.Start - a.Start) * t, a.Sweep + (b.Sweep - a.Sweep) * t, a.Inner + (b.Inner - a.Inner) * t, a.Outer + (b.Outer - a.Outer) * t);
    }

    public event Action<DiskNode?>? SelectionChanged;
    public event Action<DiskNode>? Opened;
    public event Action<DiskNode>? CollectToggled;
    public event Action<int>? DetailStepped;
    public event Action<DiskNode, Point>? MenuRequested;
    public event Action<DiskNode?, Point>? HoverChanged;
    /// Raised after the rings are rebuilt, so the side list can pick up the new branch colours.
    public event Action? LaidOut;

    const double Glide = 520, Fade = 280, HoleShare = .285, Gap = 1.6;
    DiskNode? root;
    int depth = 5, activeDepth = 5; double minSweep = .003;
    Dictionary<string, Item> items = new();
    readonly List<Item> order = new(), ghosts = new();
    Item? hover; bool centerHover;
    bool frameQueued, byAge, themeReady;
    string? selectedKey;
    Size laidOut;
    Point center; double radius, hole, ring;

    public Func<DiskNode, bool>? Dimmed { get => dimmed; set { dimmed = value; RequestFrame(); } }
    Func<DiskNode, bool>? dimmed;
    public IReadOnlySet<string> Scanning { get => scanning; set { scanning = value; RequestFrame(); } }
    IReadOnlySet<string> scanning = new HashSet<string>();
    public bool ColorByAge { get => byAge; set { byAge = value; Relayout(false); } }
    /// Paths waiting in the 待清理 collector: drawn struck through with a red hatch until removed or recycled.
    public IReadOnlySet<string> Marked { get => marked; set { marked = value; RequestFrame(); } }
    IReadOnlySet<string> marked = new HashSet<string>();
    Color error; IBrush hatchMarked = Brushes.Transparent;
    bool IsMarked(DiskNode n) { if (marked.Count == 0) return false; for (var x = n; x != null; x = x.Parent) if (marked.Contains(x.FullPath)) return true; return false; }
    /// Lights the slice for `node` as if hovered, so the inspector's list can point into the rings.
    public void Highlight(DiskNode? node) { hover = node == null ? null : order.FirstOrDefault(i => i.Cell.Node.FullPath == node.FullPath && i.Cell.Node.Kind == node.Kind); RequestFrame(); }

    public DiskNode? Selected { get; private set; }
    internal int CellCount => order.Count;
    internal IReadOnlyList<SunburstCell> Cells => order.Select(i => i.Cell).ToArray();

    Color mapBg, surface, stroke, strokeStrong, ink, muted, subtle, accent, ageNew, ageOld;
    readonly Color[] category = new Color[10];
    IBrush hatch = Brushes.Transparent;
    Typeface regular, semibold, bold;

    public SunburstView()
    {
        ClipToBounds = true; Focusable = true;
        ActualThemeVariantChanged += (_, _) => { themeReady = false; Relayout(false); };
    }

    public void SetView(DiskNode? view, int rings, double minimumSweep, bool animate = true)
    {
        root = view; depth = Math.Max(1, rings); minSweep = minimumSweep; Relayout(animate && Animated);
    }
    public void Select(DiskNode? node)
    {
        selectedKey = node is { Kind: NodeKind.File or NodeKind.Directory } ? node.FullPath : null;
        Selected = selectedKey is null ? null : node;
        RequestFrame(); SelectionChanged?.Invoke(Selected);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == BoundsProperty && Bounds.Size != laidOut) Relayout(Animated && laidOut.Width < 40);
        else if (change.Property == IsVisibleProperty && IsVisible) RequestFrame();
    }

    void ResolveTheme()
    {
        if (themeReady) return;
        Color C(string key) => this.TryFindResource(key, ActualThemeVariant, out var v) && v is SolidColorBrush b ? b.Color : Colors.Magenta;
        (mapBg, surface, stroke, strokeStrong, ink, muted, subtle, accent, ageNew, ageOld) =
            (C("MapBg"), C("Surface"), C("Stroke"), C("StrokeStrong"), C("Ink"), C("Muted"), C("Subtle"), C("Accent"), C("AgeNew"), C("AgeOld"));
        for (var i = 0; i < category.Length; i++) category[i] = C("Cat" + (FileCategory)i);
        hatch = Hatch(A(ink, .08));
        error = C("Error"); hatchMarked = Hatch(A(error, .62));
        var family = new FontFamily(Palette.FontStack);
        regular = new Typeface(family);
        semibold = new Typeface(family, FontStyle.Normal, FontWeight.SemiBold);
        bold = new Typeface(family, FontStyle.Normal, FontWeight.Bold);
        themeReady = true;
    }

    // ---------- layout and motion ----------

    void Relayout(bool animate)
    {
        laidOut = Bounds.Size;
        if (root is null || Bounds.Width < 40 || Bounds.Height < 40) { order.Clear(); items.Clear(); ghosts.Clear(); hover = null; InvalidateVisual(); return; }
        ResolveTheme();
        center = new Point(Bounds.Width / 2, Bounds.Height / 2);
        radius = Math.Max(36, Math.Min(Bounds.Width, Bounds.Height) / 2 - 16);
        var cells = SunburstLayout.Build(root, depth, minSweep);
        var maxCellDepth = cells.Count > 0 ? cells.Max(c => c.Depth) : depth;
        // Scale ring thickness generously when a subtree is shallower than the max setting, leaving at most 1 subtle outer ring.
        activeDepth = Math.Clamp(Math.Max(maxCellDepth, Math.Min(depth, 3)), 1, depth);
        hole = radius * HoleShare;
        ring = (radius - hole) / activeDepth;

        branch.Clear(); sibling.Clear();
        var counters = new Dictionary<string, int>();
        foreach (var cell in cells)
        {
            if (cell.Node.Kind == NodeKind.Aggregate) continue;
            if (cell.Depth == 1) branch[cell.Node.FullPath] = branch.Count;
            var parent = cell.Node.Parent?.FullPath ?? "";
            counters.TryGetValue(parent, out var k); counters[parent] = k + 1; sibling[cell.Key] = k;
        }
        var now = Now(); var next = new Dictionary<string, Item>(cells.Count);
        order.Clear();
        foreach (var cell in cells)
        {
            var to = new Arc(cell.Start, cell.Sweep, hole + (cell.Depth - 1) * ring, hole + cell.Depth * ring);
            if (!items.Remove(cell.Key, out var item))
                item = new Item { From = animate ? to with { Outer = to.Inner + (to.Outer - to.Inner) * .35, Sweep = to.Sweep * .92 } : to, Appear = animate ? 0 : 1 };
            else item.From = item.Current;
            item.Current = item.From; item.Cell = cell; item.To = to; item.Start = animate ? now : now - Glide * 2;
            BuildLabels(item); next[cell.Key] = item; order.Add(item);
        }
        ghosts.RemoveAll(g => now - g.Start > Fade);
        if (animate) foreach (var old in items.Values) { old.Gone = true; old.Start = now; old.From = old.To = old.Current; ghosts.Add(old); }
        items = next;
        if (hover != null && !items.ContainsValue(hover)) hover = null;
        if (!animate) foreach (var i in order) i.Current = i.To;
        RequestFrame();
        LaidOut?.Invoke();
    }

    void BuildLabels(Item item)
    {
        item.Title = item.Detail = null; item.LabelAt = .5;
        var a = item.To; var n = item.Cell.Node;
        var mid = (a.Inner + a.Outer) / 2; var arc = 2 * mid * Math.Sin(Math.Min(Math.PI / 2, a.Sweep * Math.PI));
        var thick = a.Outer - a.Inner;
        if (thick < 15 || arc < 32) return;
        var fill = n.Kind == NodeKind.Aggregate ? Over(muted, surface, .14) : Fill(n, item.Cell.Depth, sibling.TryGetValue(item.Cell.Key, out var k) ? k : 0);
        var labelInk = Luma(fill) > .60 ? Color.FromRgb(0x24, 0x1C, 0x13) : Colors.White;
        FormattedText Text(string text, double size, Typeface face, Color color, double width) =>
            new(text, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face, size, new SolidColorBrush(color)) { MaxTextWidth = Math.Max(1, width), MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis };
        bool Inside(Point p)
        {
            var dx = p.X - center.X; var dy = p.Y - center.Y; var r = Math.Sqrt(dx * dx + dy * dy);
            var t = Math.Atan2(dx, -dy) / (2 * Math.PI); if (t < 0) t += 1;
            if (t < a.Start - 1e-6) t += 1;
            return r >= a.Inner + 2 && r <= a.Outer - 2 && t >= a.Start && t <= a.Start + a.Sweep;
        }
        bool Fits(Point at, double w, double h) =>
            Inside(new Point(at.X - w / 2, at.Y - h / 2)) && Inside(new Point(at.X + w / 2, at.Y - h / 2)) &&
            Inside(new Point(at.X - w / 2, at.Y + h / 2)) && Inside(new Point(at.X + w / 2, at.Y + h / 2));
        var name = DiskText.Name(n); var size = DiskText.Size(n.Size);
        var spots = a.Sweep > .04 ? new[] { .5, .35, .65, .22, .78, .12, .88 } : new[] { .5 };
        var bestWidth = 0.0; var full = Text(name, 11.5, semibold, labelInk, 1000).Width + 2;
        foreach (var f in spots)
        {
            var at = Polar(center, mid, a.Start + a.Sweep * f);
            for (var width = 156.0; width >= 32 && width > bestWidth; width *= .82)
            {
                var title = Text(name, width < 62 ? 10.5 : 11.5, semibold, labelInk, width);
                var detail = Text(size, 10.5, regular, A(labelInk, .82), width);
                var fit = Fits(at, Math.Max(title.Width, detail.Width), title.Height + detail.Height) ? 2 : Fits(at, title.Width, title.Height) ? 1 : 0;
                if (fit == 0) continue;
                bestWidth = width; item.LabelAt = f; item.Title = title; item.Detail = fit == 2 ? detail : null;
                break;
            }
            if (item.Title != null && bestWidth >= full) break;
        }
    }

    static double Luma(Color c) => (.299 * c.R + .587 * c.G + .114 * c.B) / 255;

    void RequestFrame()
    {
        if (frameQueued || !Animated || TopLevel.GetTopLevel(this) is not { } top)
        {
            if (!Animated) SyncImmediate();
            if (!frameQueued) InvalidateVisual();
            return;
        }
        frameQueued = true; top.RequestAnimationFrame(_ => Frame());
    }

    void SyncImmediate()
    {
        var lit = Lineage(hover);
        foreach (var i in order)
        {
            i.Current = i.To;
            i.Appear = 1;
            i.Hover = ReferenceEquals(i, hover) ? 1 : lit.Contains(i.Cell.Key) ? .5 : 0;
            i.Dim = dimmed is { } f && f(i.Cell.Node) ? 1 : 0;
        }
        ghosts.Clear();
    }

    void Frame()
    {
        frameQueued = false; var now = Now(); var busy = scanning.Count > 0;
        var lit = Lineage(hover);
        foreach (var i in order)
        {
            var t = Math.Clamp((now - i.Start) / Glide, 0, 1); var e = 1 - Math.Pow(1 - t, 4);
            i.Current = Arc.Lerp(i.From, i.To, e);
            if (i.Appear < 1) i.Appear = Math.Min(1, i.Appear + .07 + (1 - i.Appear) * .1);
            var hoverTarget = ReferenceEquals(i, hover) ? 1 : lit.Contains(i.Cell.Key) ? .5 : 0; i.Hover += (hoverTarget - i.Hover) * .35;
            var dimTarget = dimmed is { } f && f(i.Cell.Node) ? 1 : 0; i.Dim += (dimTarget - i.Dim) * .22;
            if (t < 1 || i.Appear < 1 || Math.Abs(hoverTarget - i.Hover) > .01 || Math.Abs(dimTarget - i.Dim) > .01) busy = true;
            else { i.Hover = hoverTarget; i.Dim = dimTarget; }
        }
        for (var g = ghosts.Count - 1; g >= 0; g--)
        {
            var t = (now - ghosts[g].Start) / Fade;
            if (t >= 1) ghosts.RemoveAt(g); else { ghosts[g].Appear = 1 - t; busy = true; }
        }
        InvalidateVisual();
        if (busy && IsVisible) RequestFrame();
    }

    /// Keys of the hovered slice's ancestors inside the rings: they light up so the lineage path to center is unmistakable.
    HashSet<string> Lineage(Item? item)
    {
        var set = new HashSet<string>();
        if (item == null || root == null) return set;
        for (var n = item.Cell.Node.Parent; n != null && !ReferenceEquals(n, root); n = n.Parent) set.Add(n.FullPath);
        return set;
    }

    // ---------- drawing ----------

    static Point Polar(Point c, double r, double turn) { var a = turn * 2 * Math.PI; return new Point(c.X + r * Math.Sin(a), c.Y - r * Math.Cos(a)); }

    Geometry Slice(Arc a)
    {
        var g = new StreamGeometry();
        using var cx = g.Open();
        var full = a.Sweep >= .9999; var sweep = Math.Min(a.Sweep, .99995); var mid = a.Start + sweep / 2; var end = a.Start + sweep;
        cx.BeginFigure(Polar(center, a.Outer, a.Start), true);
        cx.ArcTo(Polar(center, a.Outer, mid), new Size(a.Outer, a.Outer), 0, false, SweepDirection.Clockwise);
        cx.ArcTo(Polar(center, a.Outer, end), new Size(a.Outer, a.Outer), 0, false, SweepDirection.Clockwise);
        if (full) { cx.EndFigure(true); cx.BeginFigure(Polar(center, a.Inner, end), true); }
        else cx.LineTo(Polar(center, a.Inner, end));
        cx.ArcTo(Polar(center, a.Inner, mid), new Size(a.Inner, a.Inner), 0, false, SweepDirection.CounterClockwise);
        cx.ArcTo(Polar(center, a.Inner, a.Start), new Size(a.Inner, a.Inner), 0, false, SweepDirection.CounterClockwise);
        cx.EndFigure(true);
        return g;
    }

    Geometry OuterArc(double r, double fromTurn, double sweepTurn)
    {
        var g = new StreamGeometry();
        using var cx = g.Open();
        var sweep = Math.Clamp(sweepTurn, .001, .9999);
        var mid = fromTurn + sweep / 2; var end = fromTurn + sweep;
        cx.BeginFigure(Polar(center, r, fromTurn), false);
        cx.ArcTo(Polar(center, r, mid), new Size(r, r), 0, false, SweepDirection.Clockwise);
        cx.ArcTo(Polar(center, r, end), new Size(r, r), 0, false, SweepDirection.Clockwise);
        cx.EndFigure(false);
        return g;
    }

    static readonly FileCategory[] BranchOrder = { FileCategory.Application, FileCategory.Video, FileCategory.Document, FileCategory.Archive,
        FileCategory.Image, FileCategory.DiskImage, FileCategory.Code, FileCategory.Audio, FileCategory.System, FileCategory.Other };
    readonly Dictionary<string, int> branch = new();
    readonly Dictionary<string, int> sibling = new();

    /// The hue of the first-ring slice that holds `node` (or the node itself), so the side list can match the rings.
    public Color? BranchColor(DiskNode node)
    {
        ResolveTheme();
        if (byAge || node.Kind == NodeKind.Aggregate || root == null) return null;
        var top = node;
        while (top.Parent != null && !ReferenceEquals(top.Parent, root)) top = top.Parent;
        return branch.TryGetValue(top.FullPath, out var i) ? category[(int)BranchOrder[i % BranchOrder.Length]] : null;
    }

    Color NodeToneColor(DiskNode n)
    {
        if (byAge) return Mix(ageNew, ageOld, Math.Clamp((DateTime.UtcNow - n.LastWriteUtc).TotalDays / 540, 0, 1));
        return BranchColor(n) ?? category[(int)n.Category];
    }

    Color Fill(DiskNode n, int level, int sib)
    {
        if (byAge) return Mix(ageNew, ageOld, Math.Clamp((DateTime.UtcNow - n.LastWriteUtc).TotalDays / 540, 0, 1));
        var top = n; while (top != null && top.Parent != null && !ReferenceEquals(top.Parent, root)) top = top.Parent;
        var hue = category[(int)BranchOrder[(top != null && branch.TryGetValue(top.FullPath, out var i) ? i : 0) % BranchOrder.Length]];
        var pale = Math.Min(.56, (level - 1) * .155) + (sib % 2 == 1 ? .065 : 0);
        var c = Over(surface, hue, pale);
        return n.Kind == NodeKind.File ? Over(Colors.Black, c, .06) : c;
    }

    public override void Render(DrawingContext context)
    {
        ResolveTheme();
        context.DrawRectangle(new SolidColorBrush(mapBg), null, new Rect(Bounds.Size));
        if (root == null || radius <= 0) return;

        // Subtle radial ambient backdrop behind the active rings.
        var guide = new Pen(new SolidColorBrush(A(ink, .04)), 1);
        for (var d = 1; d <= activeDepth; d++) context.DrawEllipse(null, guide, center, hole + d * ring, hole + d * ring);

        var gap = new Pen(new SolidColorBrush(mapBg), Gap);
        foreach (var g in ghosts) Draw(context, g, gap);
        foreach (var i in order)
            if (!ReferenceEquals(i, hover)) Draw(context, i, gap);
        // Draw hovered slice last so its subtle outward radial lift sits cleanly above neighbours.
        if (hover != null && !hover.Gone) Draw(context, hover, gap);
        DrawCenter(context);
    }

    void Draw(DrawingContext cx, Item item, Pen gap)
    {
        var isDirectHover = ReferenceEquals(item, hover);
        var a = isDirectHover ? item.Current with { Outer = item.Current.Outer + 3.0 * item.Hover } : item.Current;
        if (a.Sweep * 2 * Math.PI * a.Outer < .6 || a.Outer - a.Inner < 1) return;
        var opacity = item.Appear * (1 - item.Dim * .82);
        if (opacity < .01) return;
        var node = item.Cell.Node; var geometry = Slice(a);
        using var _ = cx.PushOpacity(opacity);
        if (node.Kind == NodeKind.Aggregate)
        {
            cx.DrawGeometry(new SolidColorBrush(Over(muted, surface, .14)), gap, geometry);
            cx.DrawGeometry(hatch, null, geometry);
        }
        else
        {
            var baseFill = Fill(node, item.Cell.Depth, sibling.TryGetValue(item.Cell.Key, out var k) ? k : 0);
            cx.DrawGeometry(new SolidColorBrush(baseFill), gap, geometry);
            // Inner-edge specular arc gives each ring crisp tactile separation.
            if (a.Sweep > .012 && a.Outer - a.Inner >= 10)
                cx.DrawGeometry(null, new Pen(new SolidColorBrush(A(Colors.White, Luma(surface) > .5 ? .20 : .10)), 1), OuterArc(a.Inner + 1.2, a.Start + .001, Math.Max(.001, a.Sweep - .002)));
        }

        if (node.Kind is NodeKind.File or NodeKind.Directory && IsMarked(node))
        {
            cx.DrawGeometry(new SolidColorBrush(A(surface, .45)), null, geometry);
            cx.DrawGeometry(hatchMarked, new Pen(new SolidColorBrush(error), 1.4), geometry);
        }
        if (item.Hover > .01)
        {
            cx.DrawGeometry(new SolidColorBrush(A(Colors.White, (isDirectHover ? .20 : .11) * item.Hover)), null, geometry);
            if (isDirectHover)
                cx.DrawGeometry(null, new Pen(new SolidColorBrush(A(Colors.White, .75 * item.Hover)), 1.6), geometry);
        }
        if (scanning.Count > 0 && node.Kind == NodeKind.Directory && scanning.Contains(node.FullPath))
            cx.DrawGeometry(null, new Pen(new SolidColorBrush(A(accent, .3 + .5 * (.5 + .5 * Math.Sin(Now() / 260)))), 1.6), geometry);
        if (selectedKey != null && node.FullPath == selectedKey && node.Kind != NodeKind.Aggregate)
        {
            cx.DrawGeometry(null, new Pen(new SolidColorBrush(Colors.White), 3.2), geometry);
            cx.DrawGeometry(null, new Pen(new SolidColorBrush(accent), 1.8), geometry);
        }

        if (item.Title is { } title && !item.Gone && item.Appear > .5)
        {
            var mid = (a.Inner + a.Outer) / 2; var at = Polar(center, mid, a.Start + a.Sweep * item.LabelAt);
            var h = title.Height + (item.Detail?.Height ?? 0);
            cx.DrawText(title, new Point(at.X - title.Width / 2, at.Y - h / 2));
            if (item.Detail is { } detail) cx.DrawText(detail, new Point(at.X - detail.Width / 2, at.Y - h / 2 + title.Height));
        }
    }

    void DrawCenter(DrawingContext cx)
    {
        var r = hole - 7; if (r < 20 || root == null) return;
        var lift = centerHover && root.Parent != null;
        var shown = hover?.Cell.Node ?? Selected ?? root;
        var isSubItem = !ReferenceEquals(shown, root);

        // Elevated center medallion with soft shadow ring.
        cx.DrawEllipse(new SolidColorBrush(A(Colors.Black, Luma(surface) > .5 ? .06 : .28)), null, new Point(center.X, center.Y + 2), r + 1, r + 1);
        cx.DrawEllipse(new SolidColorBrush(lift ? Over(accent, surface, .09) : surface),
            new Pen(new SolidColorBrush(lift ? A(accent, .65) : strokeStrong), 1.2), center, r, r);

        // Live share arc gauge around the inner rim of the center medallion.
        var gaugeR = r - 4.5;
        if (gaugeR > 14 && root.Size > 0)
        {
            cx.DrawEllipse(null, new Pen(new SolidColorBrush(A(ink, .06)), 3.2), center, gaugeR, gaugeR);
            var share = isSubItem ? Math.Clamp(shown.Size / (double)root.Size, .008, .9999) : 1.0;
            var ringColor = isSubItem ? NodeToneColor(shown) : A(accent, .45);
            cx.DrawGeometry(null, new Pen(new SolidColorBrush(ringColor), 3.2, lineCap: PenLineCap.Round), OuterArc(gaugeR, 0, share));
        }

        FormattedText T(string s, double size, Typeface face, Color c, double maxW) => new(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face, size, new SolidColorBrush(c))
        { MaxTextWidth = Math.Max(20, maxW), MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis, TextAlignment = TextAlignment.Center };

        var textW = (r - 12) * 1.72;
        var big = Math.Clamp(r / 3.3, 15, 27);
        var titleStr = ReferenceEquals(shown, root) ? (root.Name == "" ? root.FullPath : root.Name) : DiskText.Name(shown);
        var name = T(titleStr, Math.Clamp(r / 6.8, 11, 13.5), semibold, ink, textW);
        var size = T(DiskText.Size(shown.Size), big, bold, ink, textW);

        var parentName = root.Parent is { } p ? (p.Name == "" ? p.FullPath : p.Name) : "";
        var noteStr = lift
            ? "↑ 返回 " + parentName
            : ReferenceEquals(shown, root)
                ? DiskText.Count(root.FileCount) + " 個檔案" + (root.Parent != null ? " · 點此回上層" : "")
                : DiskText.Percent(shown.Size, root.Size) + " · " + (shown.Kind == NodeKind.Directory ? DiskText.Count(shown.FileCount) + " 個檔案" : DiskText.Category(shown.Category));
        var note = T(noteStr, 10.5, lift ? semibold : regular, lift ? accent : muted, textW);

        var total = name.Height + size.Height + note.Height + 4;
        var y = center.Y - total / 2;
        var x = center.X - textW / 2;
        cx.DrawText(name, new Point(x, y)); y += name.Height + 1;
        cx.DrawText(size, new Point(x, y)); y += size.Height + 3;
        cx.DrawText(note, new Point(x, y));
    }

    // ---------- pointer & wheel ----------

    (Item? Item, bool Center) Hit(Point p)
    {
        var dx = p.X - center.X; var dy = p.Y - center.Y; var r = Math.Sqrt(dx * dx + dy * dy);
        if (r <= hole - 6) return (null, true);
        var turn = Math.Atan2(dx, -dy) / (2 * Math.PI); if (turn < 0) turn += 1;
        for (var i = order.Count - 1; i >= 0; i--)
        {
            var a = order[i].Current;
            if (r >= a.Inner && r < a.Outer + 3 && turn >= a.Start && turn < a.Start + a.Sweep) return (order[i], false);
        }
        return (null, false);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this); var (hit, inCenter) = Hit(p);
        if (!ReferenceEquals(hit, hover) || inCenter != centerHover) { hover = hit; centerHover = inCenter; RequestFrame(); }
        HoverChanged?.Invoke(hit?.Cell.Node, p);
        Cursor = hit is { Cell.Node.Kind: NodeKind.Directory or NodeKind.File } || inCenter && root?.Parent != null
            ? new Cursor(StandardCursorType.Hand) : new Cursor(StandardCursorType.Arrow);
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (hover != null || centerHover) { hover = null; centerHover = false; RequestFrame(); }
        HoverChanged?.Invoke(null, default);
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        if (e.KeyModifiers.HasFlag(KeyModifiers.Control) && Math.Abs(e.Delta.Y) > .01)
        {
            DetailStepped?.Invoke(e.Delta.Y > 0 ? 1 : -1);
            e.Handled = true;
        }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        var point = e.GetCurrentPoint(this); var (item, inCenter) = Hit(point.Position); var hit = item?.Cell.Node;
        if (point.Properties.IsRightButtonPressed)
        {
            if (hit is { Kind: NodeKind.File or NodeKind.Directory }) { Select(hit); MenuRequested?.Invoke(hit, point.Position); }
            e.Handled = true; return;
        }
        if (!point.Properties.IsLeftButtonPressed) return;
        if (inCenter) { if (root?.Parent is { } up) Opened?.Invoke(up); else Select(null); e.Handled = true; return; }
        if (hit is { Kind: NodeKind.File or NodeKind.Directory })
        {
            if (e.KeyModifiers.HasFlag(KeyModifiers.Control)) { CollectToggled?.Invoke(hit); e.Handled = true; return; }
            if (e.KeyModifiers.HasFlag(KeyModifiers.Alt) || e.KeyModifiers.HasFlag(KeyModifiers.Shift)) { Select(hit); e.Handled = true; return; }
        }
        // One click on a folder zooms into it (DaisyDisk); a file (or background) updates the inspector selection.
        if (hit is { Kind: NodeKind.Directory }) { Opened?.Invoke(hit); e.Handled = true; return; }
        Select(hit);
    }

    static readonly double Clock0 = System.Diagnostics.Stopwatch.GetTimestamp();
    static double Now() => (System.Diagnostics.Stopwatch.GetTimestamp() - Clock0) * 1000d / System.Diagnostics.Stopwatch.Frequency;
}
