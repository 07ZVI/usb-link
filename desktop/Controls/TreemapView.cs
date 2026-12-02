using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Suhang.Desktop.DiskUsage;

namespace Suhang.Desktop;

/// Draws the disk treemap and owns its motion. Geometry comes from `TreemapLayout` (backend); cells are matched across
/// layouts by `TreemapCell.Key`, so zooming, scanning and deleting glide instead of jumping. Nothing here measures files.
internal sealed class TreemapView : Control
{
    sealed class Item
    {
        public TreemapCell Cell = null!;
        public Rect From, To, Current;
        public double Start, Appear = 1, Hover, Dim;
        public bool Gone;
        public FormattedText? Title, Detail, Right;
        public bool Big;
    }

    public event Action<DiskNode?>? SelectionChanged;
    public event Action<DiskNode>? Opened;
    public event Action<DiskNode>? CollectToggled;
    public event Action<int>? DetailStepped;
    public event Action<DiskNode, Point>? MenuRequested;
    public event Action<DiskNode?, Point>? HoverChanged;

    /// False in smoke tests and previews that screenshot: cells jump straight to their place.
    internal static bool Animated = true;
    const double Glide = 500, Fade = 300;
    static readonly double Clock0 = Stopwatch.GetTimestamp();
    static double Now() => (Stopwatch.GetTimestamp() - Clock0) * 1000d / Stopwatch.Frequency;

    DiskNode? root;
    LayoutOptions options = new();
    Dictionary<string, Item> items = new();
    readonly List<Item> order = new(), ghosts = new();
    Item? hover;
    bool frameQueued, byAge, themeReady;
    string? selectedKey;
    Size laidOut;

    /// Cells for which this returns true are dimmed (filter misses). Null: nothing is dimmed.
    public Func<DiskNode, bool>? Dimmed { get => dimmed; set { dimmed = value; RequestFrame(); } }
    Func<DiskNode, bool>? dimmed;
    /// Paths of folders being read right now; their outline pulses.
    public IReadOnlySet<string> Scanning { get => scanning; set { scanning = value; RequestFrame(); } }
    IReadOnlySet<string> scanning = new HashSet<string>();
    public bool ColorByAge { get => byAge; set { byAge = value; Relayout(false); } }
    /// Paths waiting in the 待清理 collector: drawn struck through with a red hatch until removed or recycled.
    public IReadOnlySet<string> Marked { get => marked; set { marked = value; RequestFrame(); } }
    IReadOnlySet<string> marked = new HashSet<string>();
    Color error; IBrush hatchMarked = Brushes.Transparent;
    FormattedText? markedBadgeText;
    bool IsMarked(DiskNode n) { if (marked.Count == 0) return false; for (var x = n; x != null; x = x.Parent) if (marked.Contains(x.FullPath)) return true; return false; }
    /// Lights the item for `node` as if hovered, so the inspector's list can point into the map.
    public void Highlight(DiskNode? node) { hover = node == null ? null : order.FirstOrDefault(i => i.Cell.Node.FullPath == node.FullPath && !i.Cell.HasHeader) ?? order.FirstOrDefault(i => i.Cell.Node.FullPath == node?.FullPath); RequestFrame(); }

    public DiskNode? Root => root;
    public DiskNode? Selected { get; private set; }
    internal int CellCount => order.Count;
    internal IReadOnlyList<TreemapCell> Cells => order.Select(i => i.Cell).ToArray();

    // Theme colors, resolved once per theme.
    Color mapBg, surface, stroke, strokeStrong, ink, muted, accent, ageNew, ageOld;
    readonly Color[] category = new Color[10];
    readonly Dictionary<Color, IBrush> gradients = new();
    IBrush hatchLight = Brushes.Transparent, hatchFree = Brushes.Transparent;
    Typeface regular, semibold, bold;

    public TreemapView()
    {
        ClipToBounds = true; Focusable = true; Cursor = new Cursor(StandardCursorType.Arrow);
        ActualThemeVariantChanged += (_, _) => { themeReady = false; Relayout(false); };
    }

    // ---------- model ----------

    public void SetView(DiskNode? view, LayoutOptions layout, bool animate = true)
    {
        root = view; options = layout; Relayout(animate && Animated);
    }
    public void Select(DiskNode? node)
    {
        selectedKey = node is null ? null : node.Kind switch { NodeKind.Aggregate or NodeKind.FreeSpace => null, _ => node.FullPath };
        Selected = selectedKey is null ? null : node;
        RequestFrame(); SelectionChanged?.Invoke(Selected);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == BoundsProperty && Bounds.Size != laidOut) Relayout(Animated && laidOut.Width > 0);
        if (change.Property == IsVisibleProperty && IsVisible) RequestFrame();
    }

    void ResolveTheme()
    {
        if (themeReady) return;
        Color C(string key) => this.TryFindResource(key, ActualThemeVariant, out var v) && v is SolidColorBrush b ? b.Color : Colors.Magenta;
        (mapBg, surface, stroke, strokeStrong, ink, muted, accent, ageNew, ageOld) =
            (C("MapBg"), C("Surface"), C("Stroke"), C("StrokeStrong"), C("Ink"), C("Muted"), C("Accent"), C("AgeNew"), C("AgeOld"));
        for (var i = 0; i < category.Length; i++) category[i] = C("Cat" + (FileCategory)i);
        gradients.Clear();
        hatchLight = Hatch(A(ink, .065)); hatchFree = Hatch(A(ink, .07));
        error = C("Error"); hatchMarked = Hatch(A(error, .52));
        var family = new FontFamily(Palette.FontStack);
        regular = new Typeface(family);
        semibold = new Typeface(family, FontStyle.Normal, FontWeight.SemiBold);
        bold = new Typeface(family, FontStyle.Normal, FontWeight.Bold);
        markedBadgeText = new FormattedText("待清理", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, semibold, 10, Brushes.White);
        themeReady = true;
    }

    internal static Color Mix(Color a, Color b, double t) => Color.FromArgb(
        (byte)Math.Round(a.A + (b.A - a.A) * t), (byte)Math.Round(a.R + (b.R - a.R) * t),
        (byte)Math.Round(a.G + (b.G - a.G) * t), (byte)Math.Round(a.B + (b.B - a.B) * t));
    internal static Color A(Color c, double alpha) => Color.FromArgb((byte)Math.Round(255 * alpha), c.R, c.G, c.B);
    /// `top` at `amount` over opaque `under`.
    internal static Color Over(Color top, Color under, double amount) => Color.FromRgb(
        (byte)Math.Round(under.R + (top.R - under.R) * amount), (byte)Math.Round(under.G + (top.G - under.G) * amount), (byte)Math.Round(under.B + (top.B - under.B) * amount));

    internal static IBrush Hatch(Color line)
    {
        var drawing = new GeometryDrawing { Pen = new Pen(new SolidColorBrush(line), 1), Geometry = Geometry.Parse("M0,8 L8,0 M-1,1 L1,-1 M7,9 L9,7") };
        return new DrawingBrush(drawing) { TileMode = TileMode.Tile, Stretch = Stretch.None,
            SourceRect = new RelativeRect(0, 0, 8, 8, RelativeUnit.Absolute), DestinationRect = new RelativeRect(0, 0, 8, 8, RelativeUnit.Absolute) };
    }

    IBrush Gradient(Color c)
    {
        if (!gradients.TryGetValue(c, out var brush))
            gradients[c] = brush = new LinearGradientBrush {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Over(Colors.White, c, .08), 0), new GradientStop(c, .45), new GradientStop(Over(Colors.Black, c, .11), 1) } };
        return brush;
    }

    Color CategoryColor(DiskNode n) => category[(int)n.Category];
    Color AgeColor(DiskNode n) => Mix(ageNew, ageOld, Math.Clamp((DateTime.UtcNow - n.LastWriteUtc).TotalDays / 540, 0, 1));

    // ---------- layout and motion ----------

    void Relayout(bool animate)
    {
        laidOut = Bounds.Size;
        if (root is null || Bounds.Width < 16 || Bounds.Height < 16)
        {
            order.Clear(); items.Clear(); ghosts.Clear(); hover = null; InvalidateVisual(); return;
        }
        ResolveTheme();
        var cells = TreemapLayout.Build(root, new RectD(0, 0, Bounds.Width, Bounds.Height), options);
        var now = Now(); var next = new Dictionary<string, Item>(cells.Count);
        order.Clear();
        foreach (var cell in cells)
        {
            var to = new Rect(cell.Bounds.X, cell.Bounds.Y, cell.Bounds.Width, cell.Bounds.Height);
            if (!items.Remove(cell.Key, out var item))
            {
                var from = animate ? to.Deflate(Math.Min(to.Width, to.Height) * .03) : to;
                item = new Item { From = from, Current = from, Appear = animate ? 0 : 1 };
            }
            else { item.From = item.Current; }
            item.Cell = cell; item.To = to; item.Start = animate ? now : now - Glide * 2;
            BuildLabels(item); next[cell.Key] = item; order.Add(item);
        }
        ghosts.RemoveAll(g => now - g.Start > Fade);
        if (animate) foreach (var old in items.Values) { old.Gone = true; old.Start = now; old.To = old.From = old.Current; ghosts.Add(old); }
        items = next;
        if (hover != null && !items.ContainsValue(hover)) hover = null;
        if (!animate) foreach (var i in order) i.Current = i.To;
        RequestFrame();
    }

    void BuildLabels(Item item)
    {
        item.Title = item.Detail = item.Right = null; item.Big = false;
        var cell = item.Cell; var n = cell.Node; var w = item.To.Width - 2; var h = item.To.Height - 2;
        FormattedText Text(string text, double size, Typeface face, Color color, double width) =>
            new(text, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face, size, new SolidColorBrush(color))
            { MaxTextWidth = Math.Max(1, width), MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis };
        var name = DiskText.Name(n);
        if (cell.HasHeader)
        {
            item.Right = Text(DiskText.Size(n.Size), 10.5, regular, muted, 92);
            // Leave a clean 12-pt cushion between the folder name and right-aligned size so they never collide.
            var room = w - 38 - item.Right.Width;
            item.Title = room >= 26 ? Text(name, 11.5, semibold, ink, room) : null;
            if (item.Title == null && w - 28 < item.Right.Width) item.Right = null;
        }
        else if (w >= 42 && h >= 18)
        {
            var onFill = n.Kind is NodeKind.File or NodeKind.Directory;
            var fill = onFill ? FillColor(n) : surface;
            var dark = onFill && Luma(fill) > .60;
            var main = !onFill ? muted : dark ? Color.FromRgb(0x24, 0x1C, 0x13) : Colors.White;
            var soft = !onFill ? muted : A(main, dark ? .72 : .85);
            var size = DiskText.Size(n.Size);
            var pct = n.Kind != NodeKind.FreeSpace && root is { Size: > 0 } ? DiskText.Percent(n.Size, root.Size) : "";
            if (w >= 118 && h >= 82)
            {
                item.Big = true;
                item.Detail = Text(size, Math.Clamp(Math.Min(w / 6.8, h / 4.0), 15, 26), bold, main, w - 20);
                item.Title = Text(pct == "" ? name : name + "  ·  " + pct, 12, semibold, soft, w - 20);
            }
            else
            {
                item.Title = Text(name, h < 30 ? 11 : 12, semibold, main, w - 14);
                if (h >= 34) item.Detail = Text(size + (h >= 60 && pct != "" ? " · " + pct : ""), 11, regular, soft, w - 14);
            }
        }
    }

    static double Luma(Color c) => (.299 * c.R + .587 * c.G + .114 * c.B) / 255;
    Color FillColor(DiskNode n)
    {
        var c = byAge ? AgeColor(n) : CategoryColor(n);
        return n.Kind == NodeKind.Directory ? Over(c, surface, .74) : c;
    }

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
        foreach (var i in order)
        {
            i.Current = i.To;
            i.Appear = 1;
            i.Hover = ReferenceEquals(i, hover) ? 1 : 0;
            i.Dim = dimmed is { } f && Dimmable(i) && f(i.Cell.Node) ? 1 : 0;
        }
        ghosts.Clear();
    }

    void Frame()
    {
        frameQueued = false; var now = Now(); var busy = scanning.Count > 0;
        foreach (var i in order)
        {
            var t = Math.Clamp((now - i.Start) / Glide, 0, 1); var e = 1 - Math.Pow(1 - t, 4);
            i.Current = new Rect(i.From.X + (i.To.X - i.From.X) * e, i.From.Y + (i.To.Y - i.From.Y) * e,
                i.From.Width + (i.To.Width - i.From.Width) * e, i.From.Height + (i.To.Height - i.From.Height) * e);
            if (i.Appear < 1) i.Appear = Math.Min(1, i.Appear + .075 + (1 - i.Appear) * .1);
            var hoverTarget = ReferenceEquals(i, hover) ? 1 : 0; i.Hover += (hoverTarget - i.Hover) * .35;
            var dimTarget = dimmed is { } f && Dimmable(i) && f(i.Cell.Node) ? 1 : 0; i.Dim += (dimTarget - i.Dim) * .22;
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
    static bool Dimmable(Item i) => !(i.Cell.HasHeader || i.Cell.Node.Kind == NodeKind.FreeSpace);

    // ---------- drawing ----------

    public override void Render(DrawingContext context)
    {
        ResolveTheme();
        context.DrawRectangle(new SolidColorBrush(mapBg), null, new Rect(Bounds.Size));
        foreach (var g in ghosts) Draw(context, g);
        foreach (var i in order) Draw(context, i);
    }

    void Draw(DrawingContext cx, Item item)
    {
        var rect = item.Current.Deflate(1);
        if (rect.Width < 2 || rect.Height < 2) return;
        var opacity = item.Appear * (1 - item.Dim * .84);
        if (opacity < .01) return;
        var node = item.Cell.Node; var radius = Math.Min(8, Math.Min(rect.Width, rect.Height) / 3);
        if (node.Kind == NodeKind.Directory && !item.Cell.IsLeaf && !item.Cell.HasHeader) return;
        using var _ = cx.PushOpacity(opacity);
        var isSelected = selectedKey != null && node.FullPath == selectedKey;
        var pulse = scanning.Count > 0 && item.Cell.HasHeader && scanning.Contains(node.FullPath) ? .5 + .5 * Math.Sin(Now() / 260) : 0;
        var markedItem = IsMarked(node) && node.Kind is NodeKind.File or NodeKind.Directory;

        switch (node.Kind)
        {
            case NodeKind.FreeSpace:
                cx.DrawRectangle(new SolidColorBrush(surface), new Pen(new SolidColorBrush(strokeStrong), 1), rect, radius, radius);
                cx.DrawRectangle(hatchFree, null, rect.Deflate(1), radius, radius);
                break;
            case NodeKind.Aggregate:
                cx.DrawRectangle(new SolidColorBrush(A(ink, .05)), new Pen(new SolidColorBrush(A(ink, .08)), 1), rect, radius, radius);
                break;
            default:
                var c = byAge ? AgeColor(node) : CategoryColor(node);
                if (item.Cell.HasHeader)
                {
                    var tint = byAge ? Over(ink, surface, .06) : Over(c, surface, .14);
                    var rim = byAge ? strokeStrong : A(c, .40);
                    cx.DrawRectangle(new SolidColorBrush(tint), new Pen(new SolidColorBrush(rim), 1), rect, radius, radius);
                    if (item.Title != null || item.Right != null)
                        cx.DrawRectangle(new SolidColorBrush(c), null, new Rect(rect.X + 7, rect.Y + 5, 7, 7), 2.5, 2.5);
                }
                else
                {
                    var fill = FillColor(node);
                    cx.DrawRectangle(byAge ? new SolidColorBrush(fill) : Gradient(fill), null, rect, radius, radius);
                    // Crisp inner highlight bevel makes cushioned tiles read cleanly even when same-category siblings touch.
                    if (rect.Width >= 14 && rect.Height >= 14)
                        cx.DrawRectangle(null, new Pen(new SolidColorBrush(A(Colors.White, Luma(surface) > .5 ? .24 : .14)), 1), rect.Deflate(.5), Math.Max(1, radius - .5), Math.Max(1, radius - .5));
                }
                break;
        }

        if (markedItem)
        {
            var directlyMarked = marked.Contains(node.FullPath);
            cx.DrawRectangle(new SolidColorBrush(A(surface, .42)), null, rect, radius, radius);
            cx.DrawRectangle(hatchMarked, new Pen(new SolidColorBrush(error), directlyMarked ? 1.6 : 1.0), rect.Deflate(.75), radius, radius);
            if (directlyMarked && !item.Cell.HasHeader && markedBadgeText is { } badge &&
                (item.Big || rect.Width >= 76 && rect.Height >= 56))
            {
                var bw = badge.Width + 12; var bh = badge.Height + 4;
                var bx = rect.Right - bw - 7;
                // Big tiles anchor text bottom-left (so top-right is open); compact tiles anchor text top-left (so bottom-right is open).
                var by = item.Big ? rect.Y + 6 : rect.Bottom - bh - 6;
                cx.DrawRectangle(new SolidColorBrush(error), null, new Rect(bx, by, bw, bh), bh / 2, bh / 2);
                cx.DrawText(badge, new Point(bx + 6, by + 2));
            }
            else if (directlyMarked && item.Cell.HasHeader && markedBadgeText is { } hBadge && rect.Width >= 145)
            {
                var bw = hBadge.Width + 10; var bh = hBadge.Height + 2;
                var rightW = item.Right?.Width ?? 0;
                var bx = rect.Right - rightW - bw - 14;
                var by = rect.Y + 1.5;
                cx.DrawRectangle(new SolidColorBrush(error), null, new Rect(bx, by, bw, bh), bh / 2, bh / 2);
                cx.DrawText(hBadge, new Point(bx + 5, by + 1));
            }
        }
        if (item.Hover > .01)
        {
            if (!item.Cell.HasHeader && node.Kind != NodeKind.FreeSpace)
                cx.DrawRectangle(new SolidColorBrush(A(Colors.White, .16 * item.Hover)), null, rect, radius, radius);
            cx.DrawRectangle(null, new Pen(new SolidColorBrush(A(Colors.White, .85 * item.Hover)), 2.2), rect.Deflate(1), radius, radius);
        }
        if (pulse > 0) cx.DrawRectangle(null, new Pen(new SolidColorBrush(A(accent, .25 + .6 * pulse)), 1.5), rect, radius, radius);
        if (isSelected)
        {
            // High-contrast dual ring so the selected folder or file stands out on any warm hue.
            cx.DrawRectangle(null, new Pen(new SolidColorBrush(Colors.White), 3.4), rect.Deflate(1.2), Math.Max(1, radius - 1), Math.Max(1, radius - 1));
            cx.DrawRectangle(null, new Pen(new SolidColorBrush(accent), 2.0), rect.Deflate(.5), radius, radius);
        }

        if (item.Title is { } title && !item.Gone && !(node.Kind == NodeKind.Aggregate && rect.Width * rect.Height < 9000))
        {
            if (item.Big && item.Detail is { } number)
            {
                var pad = 10;
                var nameY = rect.Bottom - pad - title.Height;
                cx.DrawText(number, new Point(rect.X + pad, nameY - number.Height + 1));
                cx.DrawText(title, new Point(rect.X + pad, nameY));
                return;
            }
            var origin = item.Cell.HasHeader ? new Point(rect.X + 19, rect.Y + 1) : new Point(rect.X + 8, rect.Y + 6);
            if (item.Cell.HasHeader || rect.Width >= 42 && rect.Height >= 18) cx.DrawText(title, origin.Y + title.Height > rect.Bottom - 2 ? new Point(origin.X, rect.Y + (rect.Height - title.Height) / 2) : origin);
            if (item.Detail is { } detail && !item.Cell.HasHeader) cx.DrawText(detail, new Point(rect.X + 8, rect.Y + 6 + 16));
        }
        if (item.Right is { } right && !item.Gone) cx.DrawText(right, new Point(rect.Right - 7 - right.Width, rect.Y + 2));
    }

    // ---------- pointer & wheel ----------

    Item? Hit(Point p)
    {
        for (var i = order.Count - 1; i >= 0; i--) if (order[i].Current.Contains(p)) return order[i];
        return null;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this); var hit = Hit(p);
        if (!ReferenceEquals(hit, hover)) { hover = hit; RequestFrame(); }
        HoverChanged?.Invoke(hit?.Cell.Node, p);
        Cursor = hit is { Cell.Node.Kind: NodeKind.Directory or NodeKind.File } ? new Cursor(StandardCursorType.Hand) : new Cursor(StandardCursorType.Arrow);
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (hover != null) { hover = null; RequestFrame(); }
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
        var point = e.GetCurrentPoint(this); var hit = Hit(point.Position)?.Cell.Node;
        if (point.Properties.IsRightButtonPressed)
        {
            if (hit is { Kind: NodeKind.File or NodeKind.Directory }) { Select(hit); MenuRequested?.Invoke(hit, point.Position); }
            e.Handled = true; return;
        }
        if (!point.Properties.IsLeftButtonPressed) return;
        if (hit is { Kind: NodeKind.File or NodeKind.Directory } && !ReferenceEquals(hit, root))
        {
            if (e.KeyModifiers.HasFlag(KeyModifiers.Control)) { CollectToggled?.Invoke(hit); e.Handled = true; return; }
            if (e.KeyModifiers.HasFlag(KeyModifiers.Alt) || e.KeyModifiers.HasFlag(KeyModifiers.Shift)) { Select(hit); e.Handled = true; return; }
        }
        // A folder (its header, or a folder tile) zooms in on one click; a file is selected for the inspector.
        if (hit is { Kind: NodeKind.Directory } && !ReferenceEquals(hit, root)) { Opened?.Invoke(hit); e.Handled = true; return; }
        // The current folder is the page itself (the inspector already shows it); clicking its ground clears the selection.
        Select(ReferenceEquals(hit, root) || hit is { Kind: NodeKind.Aggregate or NodeKind.FreeSpace } ? null : hit);
    }
}

/// Shared number and name formatting for the disk views (1 KB = 1024 B, as in the task manager).
internal static class DiskText
{
    internal static string Size(long bytes) => bytes switch {
        >= 1L << 30 => (bytes / 1073741824d).ToString(bytes >= 10L << 30 ? "0.0" : "0.00", CultureInfo.InvariantCulture) + " GB",
        >= 1L << 20 => (bytes / 1048576d).ToString(bytes >= 100L << 20 ? "0" : "0.0", CultureInfo.InvariantCulture) + " MB",
        >= 1L << 10 => Math.Round(bytes / 1024d).ToString(CultureInfo.InvariantCulture) + " KB",
        _ => bytes.ToString(CultureInfo.InvariantCulture) + " B" };
    internal static string Percent(long part, long whole) => whole <= 0 ? "—" : part * 100d / whole is var p && p < .1 ? "<0.1%" : p.ToString(p < 10 ? "0.0" : "0", CultureInfo.InvariantCulture) + "%";
    internal static string Count(long n) => n.ToString("N0", CultureInfo.InvariantCulture);
    internal static string Name(DiskNode n) => n.Kind switch {
        NodeKind.Aggregate => Count(n.FileCount) + " 個小項目", NodeKind.FreeSpace => "可用空間", _ => n.Name };
    internal static string Ago(DateTime utc)
    {
        var days = (DateTime.UtcNow - utc).TotalDays;
        return utc == default ? "—" : days < 1 ? "今天" : days < 30 ? Math.Round(days) + " 天前" : days < 365 ? Math.Round(days / 30) + " 個月前" : (days / 365).ToString("0.0", CultureInfo.InvariantCulture) + " 年前";
    }
    internal static string Category(FileCategory c) => FileCategories.Label(c);
}
