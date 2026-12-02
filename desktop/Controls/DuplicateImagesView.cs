using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Suhang.Desktop.DiskUsage;
using Path = System.IO.Path;

namespace Suhang.Desktop;

/// Interactive duplicate & visually similar image studio inside the Disk Space Analyzer:
/// groups identical (SHA-256) and perceptually similar (128-bit dHash + RGB grid) photos, offers one-click Smart Select
/// presets that always preserve at least one keeper per group, supports reference-folder protection, and feeds into the
/// unified 待清理 collector or direct Recycle Bin cleanup.
internal sealed class DuplicateImagesView : Border
{
    public event Action<(DuplicateImageGroup Group, ImageEntry Selected)?>? FocusChanged;
    public event Action<IReadOnlyList<string>>? AddToCollectorRequested;
    public event Action<IReadOnlyList<ImageEntry>>? RecycleCheckedRequested;
    public event Action<string>? RevealRequested;

    const int PageStep = 60;
    readonly Border headerHost;
    readonly StackPanel groupStack = new() { Spacing = 12 };
    readonly ScrollViewer scroller;
    readonly HashSet<string> checkedPaths = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    readonly HashSet<string> protectedDirs = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    readonly Dictionary<string, (Border Tile, bool IsChecked)> tileLookup = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    string currentRoot = "";
    IReadOnlyList<ImageEntry> scannedEntries = Array.Empty<ImageEntry>();
    IReadOnlyList<DuplicateImageGroup> groups = Array.Empty<DuplicateImageGroup>();
    DuplicateSimilarityMode similarityMode = DuplicateSimilarityMode.HighSimilarity;
    SmartKeepRule activeRule = SmartKeepRule.BestQuality;
    (DuplicateImageGroup Group, ImageEntry Selected)? focused;
    CancellationTokenSource? scanCts;
    bool isScanning, hasCompletedRoot;
    int scanDone, scanTotal, visibleLimit = PageStep, scanSession, groupSession;
    string scanCurrentName = "";

    public DuplicateImagesView()
    {
        headerHost = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(14, 10) }
            .Res(BackgroundProperty, "Field").Res(BorderBrushProperty, "LineStrong");
        scroller = new ScrollViewer
        {
            Content = groupStack,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Padding = new Thickness(14, 12, 14, 16)
        };
        Child = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,*"),
            Children = { headerHost, scroller }
        };
        Grid.SetRow(scroller, 1);
        ActualThemeVariantChanged += (_, _) => RebuildAll();
    }

    public string CurrentRoot => currentRoot;
    public bool IsScanning => isScanning;
    public IReadOnlyList<DuplicateImageGroup> Groups => groups;
    public IReadOnlySet<string> CheckedPaths => checkedPaths;
    public IReadOnlySet<string> ProtectedDirectories => protectedDirs;
    public (DuplicateImageGroup Group, ImageEntry Selected)? Focused => focused;

    public void CancelScan()
    {
        scanSession++;
        groupSession++;
        scanCts?.Cancel();
        isScanning = false;
        hasCompletedRoot = false;
    }

    public void ScanFolder(string folderPath, bool forceRescan = false)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath)) return;
        var norm = Path.GetFullPath(folderPath);
        if (!forceRescan && (isScanning || hasCompletedRoot) &&
            string.Equals(currentRoot, norm, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            RebuildHeader();
            return;
        }

        scanCts?.Cancel();
        var cts = scanCts = new CancellationTokenSource();
        var mine = ++scanSession;
        groupSession++;
        currentRoot = norm;
        isScanning = true;
        hasCompletedRoot = false;
        scanDone = 0; scanTotal = 0; scanCurrentName = "";
        visibleLimit = PageStep;
        scannedEntries = Array.Empty<ImageEntry>();
        groups = Array.Empty<DuplicateImageGroup>();
        checkedPaths.Clear();
        focused = null;
        FocusChanged?.Invoke(null);
        RebuildAll();

        var progress = new Progress<DuplicateScanProgress>(p =>
        {
            if (mine != scanSession) return;
            scanDone = p.Processed;
            scanTotal = p.Total;
            scanCurrentName = p.CurrentPath;
            RebuildHeader();
        });

        _ = RunScanAsync(norm, mine, progress, cts.Token);
    }

    async Task RunScanAsync(string norm, int mine, IProgress<DuplicateScanProgress> progress, CancellationToken ct)
    {
        try
        {
            var entries = await DuplicateImageScanner.ScanDirectoryAsync(norm, progress, ct);
            if (mine != scanSession) return;
            scannedEntries = entries;
            isScanning = false;
            hasCompletedRoot = true;
            Regroup(applySmartRule: true);
        }
        catch (OperationCanceledException)
        {
            if (mine == scanSession) { isScanning = false; hasCompletedRoot = false; RebuildAll(); }
        }
        catch
        {
            if (mine == scanSession) { isScanning = false; hasCompletedRoot = false; RebuildAll(); }
        }
    }

    public void SetSimilarityMode(DuplicateSimilarityMode mode)
    {
        if (similarityMode == mode) return;
        similarityMode = mode;
        visibleLimit = PageStep;
        Regroup(applySmartRule: true);
    }

    public void ApplySmartRule(SmartKeepRule rule)
    {
        activeRule = rule;
        checkedPaths.Clear();
        foreach (var p in DuplicateImageScanner.ApplySmartSelection(groups, rule, protectedDirs))
            checkedPaths.Add(p);
        RebuildAll();
        if (focused is { } f) FocusChanged?.Invoke(f);
    }

    public void ToggleCheck(DuplicateImageGroup group, ImageEntry item)
    {
        if (IsDirectoryProtected(item.DirectoryPath)) return;
        if (checkedPaths.Contains(item.FullPath))
        {
            checkedPaths.Remove(item.FullPath);
        }
        else
        {
            // Safety invariant: always keep at least one unchecked image in each group!
            var uncheckedCount = group.Items.Count(x => !checkedPaths.Contains(x.FullPath));
            if (uncheckedCount <= 1)
            {
                // Swap: uncheck the best other item so at least 1 remains kept.
                var fallback = group.Items.FirstOrDefault(x => !SamePath(x.FullPath, item.FullPath));
                if (fallback != null) checkedPaths.Remove(fallback.FullPath);
            }
            checkedPaths.Add(item.FullPath);
        }
        RebuildAll();
        if (focused is { } f) FocusChanged?.Invoke(f);
    }

    public void KeepOnly(DuplicateImageGroup group, ImageEntry soleKeeper)
    {
        checkedPaths.Remove(soleKeeper.FullPath);
        foreach (var other in group.Items)
        {
            if (SamePath(other.FullPath, soleKeeper.FullPath)) continue;
            if (IsDirectoryProtected(other.DirectoryPath)) continue;
            checkedPaths.Add(other.FullPath);
        }
        focused = (group, soleKeeper);
        RebuildAll();
        FocusChanged?.Invoke(focused);
    }

    public void ToggleFolderProtection(string directoryPath)
    {
        var clean = directoryPath.TrimEnd('\\', '/');
        if (!protectedDirs.Remove(clean))
        {
            protectedDirs.Add(clean);
            // Immediately uncheck any checked files inside the newly protected directory while ensuring groups remain valid.
            foreach (var g in groups)
                foreach (var item in g.Items)
                    if (IsDirectoryProtected(item.DirectoryPath))
                        checkedPaths.Remove(item.FullPath);
        }
        RebuildAll();
        if (focused is { } f) FocusChanged?.Invoke(f);
    }

    public void RemoveDeletedPaths(IEnumerable<string> removedPaths)
    {
        var gone = new HashSet<string>(removedPaths, OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        if (gone.Count == 0) return;
        foreach (var p in gone) checkedPaths.Remove(p);
        scannedEntries = scannedEntries.Where(e => !gone.Contains(e.FullPath)).ToArray();
        Regroup(applySmartRule: false);
    }

    public ImageEntry GetGroupKeeper(DuplicateImageGroup group) =>
        group.Items.FirstOrDefault(x => !checkedPaths.Contains(x.FullPath)) ?? group.BestQualityItem;

    public bool IsDirectoryProtected(string directoryPath)
    {
        if (protectedDirs.Count == 0) return false;
        var clean = directoryPath.TrimEnd('\\', '/');
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        foreach (var p in protectedDirs)
        {
            if (string.Equals(clean, p, cmp) || clean.StartsWith(p + Path.DirectorySeparatorChar, cmp))
                return true;
        }
        return false;
    }

    static bool SamePath(string a, string b) =>
        string.Equals(a, b, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    void Regroup(bool applySmartRule)
    {
        var mine = ++groupSession;
        var entries = scannedEntries;
        var modeSnapshot = similarityMode;
        if (entries.Count <= 200 || !TreemapView.Animated)
        {
            FinishRegroup(DuplicateImageScanner.GroupImages(entries, modeSnapshot), applySmartRule);
            return;
        }
        _ = Task.Run(() => DuplicateImageScanner.GroupImages(entries, modeSnapshot))
            .ContinueWith(t =>
            {
                if (t.IsFaulted)
                {
                    _ = t.Exception;
                    if (mine != groupSession) return;
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (mine != groupSession) return;
                        FinishRegroup(Array.Empty<DuplicateImageGroup>(), applySmartRule);
                    });
                    return;
                }
                if (t.IsCanceled || mine != groupSession) return;
                var grouped = t.Result;
                Dispatcher.UIThread.Post(() =>
                {
                    if (mine != groupSession) return;
                    FinishRegroup(grouped, applySmartRule);
                });
            }, TaskScheduler.Default);
    }

    void FinishRegroup(IReadOnlyList<DuplicateImageGroup> grouped, bool applySmartRule)
    {
        groups = grouped;
        if (applySmartRule)
        {
            checkedPaths.Clear();
            foreach (var p in DuplicateImageScanner.ApplySmartSelection(groups, activeRule, protectedDirs))
                checkedPaths.Add(p);
        }
        else
        {
            // Prune stale selections and ensure every remaining group still preserves >= 1 keeper.
            var valid = groups.SelectMany(g => g.Items.Select(i => i.FullPath))
                .ToHashSet(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            checkedPaths.RemoveWhere(p => !valid.Contains(p));
            foreach (var g in groups)
                if (g.Items.All(i => checkedPaths.Contains(i.FullPath)))
                    checkedPaths.Remove(g.BestQualityItem.FullPath);
        }

        if (groups.Count > 0)
        {
            if (focused is { } prev &&
                groups.FirstOrDefault(g => g.Items.Any(i => SamePath(i.FullPath, prev.Selected.FullPath))) is { } mg &&
                mg.Items.FirstOrDefault(i => SamePath(i.FullPath, prev.Selected.FullPath)) is { } mi)
            {
                focused = (mg, mi);
            }
            else
            {
                var g0 = groups[0];
                var candidate = g0.Items.FirstOrDefault(i => checkedPaths.Contains(i.FullPath)) ?? g0.Items[^1];
                focused = (g0, candidate);
            }
        }
        else focused = null;

        RebuildAll();
        FocusChanged?.Invoke(focused);
    }

    void RebuildAll()
    {
        RebuildHeader();
        RebuildGroups();
    }

    void RebuildHeader()
    {
        var pill = new StatusPill("", Scale.Caption);
        string summaryText;
        if (isScanning)
        {
            pill.Set("Busy", "正在比對圖片");
            summaryText = scanTotal > 0
                ? $"已分析 {DiskText.Count(scanDone)} / {DiskText.Count(scanTotal)} 張影像" + (scanCurrentName.Length > 0 ? " · " + scanCurrentName : "")
                : "正在搜尋資料夾內的影像檔案…";
        }
        else if (groups.Count > 0)
        {
            var checkedItems = groups.SelectMany(g => g.Items).Where(i => checkedPaths.Contains(i.FullPath)).ToList();
            var saveBytes = checkedItems.Sum(i => i.Size);
            pill.Set("Warn", $"發現 {DiskText.Count(groups.Count)} 組重複");
            summaryText = $"共掃描 {DiskText.Count(scannedEntries.Count)} 張圖片 · 已勾選 {DiskText.Count(checkedItems.Count)} 張副本（可釋放 {DiskText.Size(saveBytes)}）";
        }
        else if (currentRoot.Length > 0)
        {
            pill.Set("Ok", "沒有重複圖片");
            summaryText = $"已掃描 {DiskText.Count(scannedEntries.Count)} 張圖片，未發現重複或高度相似副本";
        }
        else
        {
            pill.Set("Idle", "圖片去重");
            summaryText = "選擇任意資料夾以比對完全相同或視覺相似的照片";
        }

        var summaryLabel = Label(summaryText, Scale.Secondary, key: "Muted");
        summaryLabel.TextTrimming = TextTrimming.CharacterEllipsis;

        var modePills = ModeStrip(
            [
                ("完全相同", DuplicateSimilarityMode.ExactOnly, "僅比對 SHA-256 內容 100% 完全一致的圖片"),
                ("高度相似", DuplicateSimilarityMode.HighSimilarity, "同時找出壓縮轉檔、縮放尺寸或微調過的相同構圖照片（推薦）"),
                ("連拍相近", DuplicateSimilarityMode.SimilarBurst, "放寬閾值以歸納連拍照片與輕微裁切版本"),
            ],
            similarityMode,
            SetSimilarityMode);

        var rescanBtn = IconButton(Icons.Retry, "重新掃描此資料夾的圖片", () => { if (currentRoot.Length > 0) ScanFolder(currentRoot, forceRescan: true); });
        rescanBtn.IsEnabled = !isScanning && currentRoot.Length > 0;

        var topRow = Columns("Auto,*,Auto,Auto",
            pill,
            WithMargin(summaryLabel, new Thickness(10, 0, 12, 0)),
            modePills,
            WithMargin(rescanBtn, new Thickness(8, 0, 0, 0)));
        foreach (var c in topRow.Children) c.VerticalAlignment = VerticalAlignment.Center;

        if (isScanning || groups.Count == 0)
        {
            headerHost.Child = topRow;
            return;
        }

        // Second row: Smart Select rules + Collector / Recycle actions
        var ruleRow = Row(6, Label("智慧勾選", Scale.Caption, FontWeight.SemiBold, "Subtle"));
        foreach (var (text, rule, tip) in new[]
        {
            ("保留最高畫質", SmartKeepRule.BestQuality, "每組自動保留解析度最高、無損優先且非暫存目錄的原圖，勾選其餘副本"),
            ("保留最早", SmartKeepRule.Oldest, "每組保留修改時間最早的原始檔案"),
            ("保留最新", SmartKeepRule.Newest, "每組保留最近修改的版本"),
            ("清空勾選", SmartKeepRule.ManualNone, "取消全部勾選，改由手動逐張挑選"),
        })
        {
            var on = activeRule == rule && (rule != SmartKeepRule.ManualNone || checkedPaths.Count == 0);
            var r = rule;
            var btn = new Button
            {
                Content = Label(text, Scale.Caption, on ? FontWeight.SemiBold : FontWeight.Medium, on ? "Accent" : "Muted"),
                Height = 25, Padding = new Thickness(9, 0), CornerRadius = new CornerRadius(12.5),
                BorderThickness = new Thickness(1), Cursor = new Cursor(StandardCursorType.Hand)
            }.Res(Button.BackgroundProperty, on ? "AccentSoft" : "Control")
             .Res(Button.BorderBrushProperty, on ? "Accent" : "Stroke");
            ToolTip.SetTip(btn, tip);
            btn.Click += (_, _) => ApplySmartRule(r);
            ruleRow.Children.Add(btn);
        }

        if (protectedDirs.Count > 0)
        {
            var clearProt = new Button
            {
                Content = Row(4, Icons.Make(Icons.Lock, 12, "Ok"), Label($"已保護 {protectedDirs.Count} 個目錄 ×", Scale.Caption, FontWeight.SemiBold, "Ok")),
                Height = 25, Padding = new Thickness(9, 0), CornerRadius = new CornerRadius(12.5),
                BorderThickness = new Thickness(1), Cursor = new Cursor(StandardCursorType.Hand)
            }.Res(Button.BackgroundProperty, "OkSoft").Res(Button.BorderBrushProperty, "Ok");
            ToolTip.SetTip(clearProt, "點擊解除所有受保護參考目錄限制");
            clearProt.Click += (_, _) => { protectedDirs.Clear(); RebuildAll(); if (focused is { } f) FocusChanged?.Invoke(f); };
            ruleRow.Children.Add(clearProt);
        }

        var checkedEntries = groups.SelectMany(g => g.Items).Where(i => checkedPaths.Contains(i.FullPath)).ToList();
        var checkedBytes = checkedEntries.Sum(i => i.Size);

        var toCollectorBtn = Action(
            checkedEntries.Count > 0 ? $"加入待清理（{checkedEntries.Count}）" : "加入待清理",
            () => { if (checkedEntries.Count > 0) AddToCollectorRequested?.Invoke(checkedEntries.Select(e => e.FullPath).ToArray()); },
            Icons.Plus);
        toCollectorBtn.Height = 27;
        toCollectorBtn.IsEnabled = checkedEntries.Count > 0;

        var recycleNowBtn = Action(
            checkedEntries.Count > 0 ? $"移至回收筒（{DiskText.Size(checkedBytes)}）" : "移至回收筒",
            () => { if (checkedEntries.Count > 0) RecycleCheckedRequested?.Invoke(checkedEntries); },
            Icons.Trash, primary: true, danger: true);
        recycleNowBtn.Height = 27;
        recycleNowBtn.IsEnabled = checkedEntries.Count > 0;

        var actionRow = Row(8, toCollectorBtn, recycleNowBtn);
        var bottomBar = Columns("*,Auto", ruleRow, actionRow);
        foreach (var c in bottomBar.Children) c.VerticalAlignment = VerticalAlignment.Center;

        headerHost.Child = Column(8, topRow, Rule(), bottomBar);
    }

    static Control ModeStrip(
        (string Label, DuplicateSimilarityMode Value, string Tip)[] items,
        DuplicateSimilarityMode current,
        Action<DuplicateSimilarityMode> onPick)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        foreach (var (text, val, tip) in items)
        {
            var on = val == current;
            var v = val;
            var lbl = Label(text, Scale.Caption, on ? FontWeight.SemiBold : FontWeight.Medium, on ? "PrimaryInk" : "Muted");
            lbl.HorizontalAlignment = HorizontalAlignment.Center;
            lbl.VerticalAlignment = VerticalAlignment.Center;
            var cell = new Border
            {
                Child = lbl, Width = 68, Height = 23, CornerRadius = new CornerRadius(11.5),
                Cursor = new Cursor(StandardCursorType.Hand)
            }.Res(BackgroundProperty, on ? "PrimaryFill" : "Transparent");
            ToolTip.SetTip(cell, tip);
            cell.PointerEntered += (_, _) => { if (!on) cell.Res(BackgroundProperty, "HoverTint"); };
            cell.PointerExited += (_, _) => { if (!on) cell.Res(BackgroundProperty, "Transparent"); };
            cell.PointerPressed += (_, e) => { if (e.GetCurrentPoint(cell).Properties.IsLeftButtonPressed) { onPick(v); e.Handled = true; } };
            row.Children.Add(cell);
        }
        return new Border
        {
            Child = row, Padding = new Thickness(2), CornerRadius = new CornerRadius(13.5), BorderThickness = new Thickness(1)
        }.Res(BackgroundProperty, "Control").Res(BorderBrushProperty, "Stroke");
    }

    void RebuildGroups()
    {
        tileLookup.Clear();
        groupStack.Children.Clear();

        if (isScanning)
        {
            groupStack.Children.Add(EmptyState.Make(
                Icons.DuplicateImages,
                "正在建立影像視覺指紋與雜湊索引…",
                "同時檢測 SHA-256 完全一致副本與縮放／轉檔／微調過的相似照片，不會修改任何原始檔案。"));
            return;
        }

        if (groups.Count == 0)
        {
            var action = similarityMode == DuplicateSimilarityMode.ExactOnly && scannedEntries.Count >= 2
                ? Action("改用「高度相似」模式重新歸納", () => SetSimilarityMode(DuplicateSimilarityMode.HighSimilarity), Icons.Search, primary: true)
                : null;
            groupStack.Children.Add(EmptyState.Make(
                Icons.Image,
                scannedEntries.Count == 0 ? "這個資料夾沒有圖片檔案" : "太棒了，沒有發現重複照片",
                scannedEntries.Count == 0
                    ? "可切換到圖片資料夾、下載目錄或磁碟根目錄再執行圖片去重。"
                    : $"共檢查 {DiskText.Count(scannedEntries.Count)} 張圖片，在目前相似度標準下皆為獨立影像。",
                action));
            return;
        }

        foreach (var group in groups.Take(visibleLimit))
            groupStack.Children.Add(BuildGroupCard(group));

        if (groups.Count > visibleLimit)
        {
            var rem = groups.Count - visibleLimit;
            var moreBtn = Action($"顯示更多重複組別（剩餘 {DiskText.Count(rem)} 組）", () =>
            {
                visibleLimit += PageStep;
                RebuildGroups();
            });
            moreBtn.HorizontalAlignment = HorizontalAlignment.Center;
            moreBtn.Margin = new Thickness(0, 6, 0, 8);
            groupStack.Children.Add(moreBtn);
        }
    }

    Control BuildGroupCard(DuplicateImageGroup group)
    {
        var isExact = group.IsExact;
        var rankBadge = new Border
        {
            CornerRadius = new CornerRadius(6), Padding = new Thickness(7, 2),
            Child = Label($"#{group.Index}", Scale.Caption, FontWeight.Bold, "Muted")
        }.Res(BackgroundProperty, "IdleSoft");

        var simText = isExact ? "100% 完全相同" : $"{group.MaxSimilarityPercent:0.#}% 視覺相似";
        var simBadge = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2),
            Child = Label(simText, Scale.Caption, FontWeight.SemiBold, isExact ? "Ok" : "Accent")
        }.Res(BackgroundProperty, isExact ? "OkSoft" : "AccentSoft");

        var checkedInGroup = group.Items.Where(i => checkedPaths.Contains(i.FullPath)).ToList();
        var groupSaved = checkedInGroup.Sum(i => i.Size);
        var metaLbl = Label(
            $"{group.Items.Count} 張圖片 · " + (groupSaved > 0 ? $"已選清理 {checkedInGroup.Count} 張（省 {DiskText.Size(groupSaved)}）" : $"最多可省 {DiskText.Size(group.MaxRecoverableBytes)}"),
            Scale.Secondary, key: "Muted");

        var keepBestBtn = new Button
        {
            Content = Label("僅留最佳畫質", Scale.Caption, FontWeight.SemiBold, "Accent"),
            Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(8, 3),
            Cursor = new Cursor(StandardCursorType.Hand)
        };
        keepBestBtn.Click += (_, _) => KeepOnly(group, group.BestQualityItem);

        var head = Columns("Auto,Auto,*,Auto",
            rankBadge,
            WithMargin(simBadge, new Thickness(6, 0, 8, 0)),
            metaLbl,
            keepBestBtn);
        foreach (var c in head.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var cardsWrap = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 10, LineSpacing = 10 };
        var hasResDiff = group.Items.Select(i => i.Pixels).Distinct().Count() > 1 ||
                         group.Items.Select(i => i.Extension).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1;
        foreach (var item in group.Items)
            cardsWrap.Children.Add(BuildPhotoCard(group, item, hasResDiff && ReferenceEquals(item, group.BestQualityItem)));

        return Card(Column(10, head, cardsWrap), new Thickness(14, 12));
    }

    Control BuildPhotoCard(DuplicateImageGroup group, ImageEntry item, bool showBestTag)
    {
        var isChecked = checkedPaths.Contains(item.FullPath);
        var isFocused = focused is { } f && SamePath(f.Selected.FullPath, item.FullPath);
        var isProt = IsDirectoryProtected(item.DirectoryPath);

        // Thumbnail preview host (176 × 108)
        var img = new Image
        {
            Stretch = Stretch.Uniform,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
        var placeholder = Icons.Make(Icons.Image, 24, "Subtle");
        placeholder.HorizontalAlignment = HorizontalAlignment.Center;
        placeholder.VerticalAlignment = VerticalAlignment.Center;

        var stageGrid = new Grid { Children = { placeholder, img } };
        AttachThumbnail(item.FullPath, img, placeholder, 260);

        // Top-left interactive check/keep pill
        var stateLabel = Label(isChecked ? "✓ 待清理" : "✓ 保留", Scale.Footnote, FontWeight.Bold, isChecked ? "OnFill" : "Ok");
        var statePill = new Border
        {
            CornerRadius = new CornerRadius(99),
            Padding = new Thickness(8, 2.5),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(6),
            BorderThickness = new Thickness(1),
            Cursor = new Cursor(StandardCursorType.Hand),
            Child = stateLabel
        }.Res(BackgroundProperty, isChecked ? "Error" : "Surface")
         .Res(BorderBrushProperty, isChecked ? "Error" : "Ok");
        ToolTip.SetTip(statePill, isChecked ? "點擊改為保留此圖片" : "點擊標記為待清理副本");
        statePill.PointerPressed += (_, e) =>
        {
            if (!e.GetCurrentPoint(statePill).Properties.IsLeftButtonPressed) return;
            ToggleCheck(group, item);
            e.Handled = true;
        };
        stageGrid.Children.Add(statePill);

        if (showBestTag)
        {
            var bestPill = new Border
            {
                CornerRadius = new CornerRadius(99),
                Padding = new Thickness(7, 2),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(6),
                Child = Label("最佳畫質", Scale.Footnote, FontWeight.SemiBold, "Accent")
            }.Res(BackgroundProperty, "Surface").Res(BorderBrushProperty, "Stroke");
            bestPill.BorderThickness = new Thickness(1);
            stageGrid.Children.Add(bestPill);
        }

        var thumbFrame = new Border
        {
            Width = 178, Height = 108,
            CornerRadius = new CornerRadius(8),
            ClipToBounds = true,
            BorderThickness = new Thickness(1),
            Child = stageGrid
        }.Res(BackgroundProperty, "MapBg").Res(BorderBrushProperty, "Stroke");

        var nameLbl = Label(item.Name, Scale.Secondary, FontWeight.SemiBold, isChecked ? "Error" : "Ink");
        nameLbl.TextTrimming = TextTrimming.CharacterEllipsis;
        nameLbl.MaxWidth = 176;

        var extUpper = item.Extension.TrimStart('.').ToUpperInvariant();
        var specStr = (item.Width > 0 ? $"{item.Width}×{item.Height} · " : "") + $"{extUpper} · {DiskText.Size(item.Size)}";
        var specLbl = Label(specStr, Scale.Caption, FontWeight.Medium, "Muted");
        specLbl.TextTrimming = TextTrimming.CharacterEllipsis;

        var relDir = currentRoot.Length > 0 ? Path.GetRelativePath(currentRoot, item.DirectoryPath) : item.DirectoryPath;
        if (relDir == ".") relDir = "（此資料夾）";
        var dirText = Label(relDir, Scale.Footnote, key: isProt ? "Ok" : "Subtle");
        dirText.TextTrimming = TextTrimming.CharacterEllipsis;
        dirText.MaxWidth = 122;
        Control dirLead = isProt ? Row(4, Icons.Make(Icons.Lock, 11, "Ok"), dirText) : dirText;

        var keepThisBtn = new Button
        {
            Content = Label("只留這張", Scale.Footnote, FontWeight.SemiBold, "Accent"),
            Padding = new Thickness(5, 1), Background = Brushes.Transparent, BorderThickness = new Thickness(0),
            Cursor = new Cursor(StandardCursorType.Hand), HorizontalAlignment = HorizontalAlignment.Right
        };
        ToolTip.SetTip(keepThisBtn, "將此張設為唯一保留原圖，並勾選同組其餘副本");
        keepThisBtn.Click += (_, _) => KeepOnly(group, item);

        var footLine = Columns("*,Auto", dirLead, keepThisBtn);
        foreach (var c in footLine.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var cardBody = Column(4, thumbFrame, nameLbl, specLbl, footLine);
        var tile = new Border
        {
            Width = 196,
            Padding = new Thickness(8),
            CornerRadius = new CornerRadius(11),
            BorderThickness = new Thickness(isFocused ? 2 : 1),
            Cursor = new Cursor(StandardCursorType.Hand),
            Child = cardBody
        }.Res(BackgroundProperty, isChecked ? "ErrorSoft" : isFocused ? "AccentSoft" : "Field")
         .Res(BorderBrushProperty, isFocused ? "Accent" : isChecked ? "Error" : "Stroke");

        ToolTip.SetTip(tile, $"{item.FullPath}\n解析度：{item.ResolutionText} · 大小：{DiskText.Size(item.Size)}\n單擊在右側並排比對 · 雙擊在檔案總管顯示");
        tileLookup[item.FullPath] = (tile, isChecked);
        bool TileFocused() => focused is { } f && SamePath(f.Selected.FullPath, item.FullPath);
        tile.PointerEntered += (_, _) => { if (!TileFocused() && !isChecked) tile.Res(BackgroundProperty, "CardHover"); };
        tile.PointerExited += (_, _) => { if (!TileFocused() && !isChecked) tile.Res(BackgroundProperty, "Field"); };
        tile.PointerPressed += (_, e) =>
        {
            if (e.Source is Control src && src.GetVisualAncestors().Prepend(src).OfType<Button>().Any()) return;
            var pt = e.GetCurrentPoint(tile);
            if (!pt.Properties.IsLeftButtonPressed) return;
            if (e.ClickCount >= 2) { RevealRequested?.Invoke(item.FullPath); e.Handled = true; return; }
            SelectFocusedTile(group, item);
            e.Handled = true;
        };
        return tile;
    }

    void SelectFocusedTile(DuplicateImageGroup group, ImageEntry item)
    {
        var previousPath = focused?.Selected.FullPath;
        focused = (group, item);
        if (previousPath != null && tileLookup.TryGetValue(previousPath, out var prev))
        {
            prev.Tile.BorderThickness = new Thickness(1);
            prev.Tile.Res(BackgroundProperty, prev.IsChecked ? "ErrorSoft" : "Field");
            prev.Tile.Res(BorderBrushProperty, prev.IsChecked ? "Error" : "Stroke");
        }
        if (tileLookup.TryGetValue(item.FullPath, out var next))
        {
            next.Tile.BorderThickness = new Thickness(2);
            next.Tile.Res(BackgroundProperty, next.IsChecked ? "ErrorSoft" : "AccentSoft");
            next.Tile.Res(BorderBrushProperty, "Accent");
        }
        FocusChanged?.Invoke(focused);
    }

    internal static void AttachThumbnail(string fullPath, Image target, Control? placeholder, int decodeWidth = 280)
    {
        if (!DuplicateImageScanner.CanPreviewImage(Path.GetExtension(fullPath))) return;
        if (!TreemapView.Animated)
        {
            var syncBmp = DuplicateImageScanner.LoadThumbnail(fullPath, decodeWidth);
            if (syncBmp != null) { target.Source = syncBmp; if (placeholder != null) placeholder.IsVisible = false; }
            return;
        }
        _ = Task.Run(() =>
        {
            var bmp = DuplicateImageScanner.LoadThumbnail(fullPath, decodeWidth);
            if (bmp == null) return;
            Dispatcher.UIThread.Post(() =>
            {
                target.Source = bmp;
                if (placeholder != null) placeholder.IsVisible = false;
            }, DispatcherPriority.Background);
        });
    }
}
