using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Text;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    PageHost? fileToolsPage;
    TabControl? fileToolsTabs;

    void OpenFileTools(int tab = 0)
    {
        if (fileToolsPage != null)
        {
            if (fileToolsTabs != null && tab >= 0 && tab < fileToolsTabs.ItemCount)
                fileToolsTabs.SelectedIndex = tab;
            fileToolsPage.Activate();
            return;
        }
        var page = fileToolsPage = NewPage("files", "檔案工具", 660, 540, keepAlive: true);
        var signatures = new FileAuditView(this, signatures: true);
        var hashes = new FileAuditView(this, signatures: false);
        var tabs = fileToolsTabs = new TabControl
        {
            ItemsSource = new[]
            {
                new TabItem { Header = "資料夾連結", Content = FolderLinkPanel() },
                new TabItem { Header = "EXE 簽章", Content = signatures.View },
                new TabItem { Header = "SHA-256", Content = hashes.View }
            }
        };
        tabs.Resources["TabItemHeaderFontSize"] = Scale.Body;
        if (tab >= 0 && tab < 3) tabs.SelectedIndex = tab;
        page.Content = AppWindow.Page(
            AppWindow.Header("檔案工具", "本機 NTFS 資料夾連結映射、執行檔數位簽章批次核對與 SHA-256 完整性校驗。"),
            tabs);
        page.Closed += (_, _) =>
        {
            signatures.Dispose();
            hashes.Dispose();
            fileToolsTabs = null;
            fileToolsPage = null;
        };
        page.Show(this);
    }

    Control FolderLinkPanel()
    {
        var source = new TextBox { Watermark = @"例如 D:\Games\SteamLibrary" };
        var link = new TextBox { Watermark = @"例如 C:\Games\SteamLibrary" };
        var status = new Notice();
        var allowed = OperatingSystem.IsWindows() && !preview;
        var fields = new StackPanel { Spacing = Scale.Regular };
        var create = Action("建立連結", async () =>
        {
            var sourcePath = source.Text?.Trim() ?? "";
            var linkPath = link.Text?.Trim() ?? "";
            fields.IsEnabled = false;
            status.Show("Busy", "正在建立資料夾連結…");
            try
            {
                await Task.Run(() => FolderJunction.Create(sourcePath, linkPath));
                status.Show("Ok", "已建立連結。現在可透過 " + linkPath + " 存取 " + sourcePath + "。");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception or ArgumentException or NotSupportedException)
            {
                var message = e is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 or 1314 }
                    ? "Windows 拒絕建立連結。請確認可在該位置建立資料夾；系統位置可能需要管理員權限。"
                    : e.Message;
                status.Show("Error", message);
            }
            finally { fields.IsEnabled = true; }
        }, Icons.Plus, primary: true);

        void Refresh() => create.IsEnabled = allowed && !string.IsNullOrWhiteSpace(source.Text) && !string.IsNullOrWhiteSpace(link.Text);
        source.TextChanged += (_, _) => Refresh();
        link.TextChanged += (_, _) => Refresh();
        Refresh();

        void ApplyPicked(string path, bool pickSource)
        {
            if (pickSource) source.Text = path;
            else
            {
                var name = Path.GetFileName((source.Text ?? "").Trim().TrimEnd('\\', '/').Replace('/', Path.DirectorySeparatorChar));
                link.Text = !string.IsNullOrEmpty(name) ? Path.Combine(path, name)
                    : Path.EndsInDirectorySeparator(path) ? path : path + Path.DirectorySeparatorChar;
                link.Focus();
                link.CaretIndex = link.Text.Length;
            }
        }

        async Task PickFolderAsync(bool pickSource)
        {
            try
            {
                var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
                {
                    Title = pickSource ? "選擇來源資料夾" : "選擇新連結的上層資料夾", AllowMultiple = false
                });
                if (picked.FirstOrDefault()?.TryGetLocalPath() is not { Length: > 0 } path) return;
                ApplyPicked(path, pickSource);
            }
            catch (Exception e) { status.Show("Error", "無法選擇資料夾。" + e.Message); }
        }

        void EnableFolderDrop(Control target, bool pickSource)
        {
            DragDrop.SetAllowDrop(target, true);
            target.AddHandler(DragDrop.DragOverEvent, (_, e) =>
            {
                e.DragEffects = e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;
            });
            target.AddHandler(DragDrop.DropEvent, (_, e) =>
            {
                var dropped = e.DataTransfer.TryGetFiles()?.FirstOrDefault()?.TryGetLocalPath();
                if (!string.IsNullOrEmpty(dropped))
                {
                    if (pickSource) source.Text = dropped;
                    else link.Text = dropped;
                }
            });
        }

        AutomationProperties.SetName(source, "來源資料夾");
        AutomationProperties.SetName(link, "新連結路徑");

        var sourceCard = SubCard(Column(Scale.Small,
            Row(8, IconTile.Solid(Icons.Folder, "TileTeal", 26),
                Column(1, Label("來源資料夾（實體檔案所在位置）", Scale.Body, FontWeight.SemiBold),
                    Label("支援直接從檔案總管拖放資料夾至此", Scale.Caption, key: "Muted"))),
            Columns("*,Auto", source, WithMargin(Action("選擇資料夾…", async () => await PickFolderAsync(true)), new Thickness(8, 0, 0, 0)))));
        EnableFolderDrop(sourceCard, true);

        var arrowConnector = new Border
        {
            HorizontalAlignment = HorizontalAlignment.Center, Padding = new Thickness(12, 4), CornerRadius = new CornerRadius(99),
            Child = Row(6, Icons.Make(Icons.Link, 14, "Accent"), Label("NTFS 目錄連結映射至", Scale.Caption, FontWeight.SemiBold, "Accent"), Icons.Make(Icons.ArrowRight, 13, "Accent"))
        }.Res(Border.BackgroundProperty, "AccentSoft");

        var linkCard = SubCard(Column(Scale.Small,
            Row(8, IconTile.Solid(Icons.Link, "TilePurple", 26),
                Column(1, Label("新連結路徑（即將建立的存取入口）", Scale.Body, FontWeight.SemiBold),
                    Label("選擇上層資料夾後會自動帶入來源資料夾名稱", Scale.Caption, key: "Muted"))),
            Columns("*,Auto", link, WithMargin(Action("選擇上層…", async () => await PickFolderAsync(false)), new Thickness(8, 0, 0, 0)))));
        EnableFolderDrop(linkCard, false);

        fields.Children.Add(sourceCard);
        fields.Children.Add(arrowConnector);
        fields.Children.Add(linkCard);

        var footerBar = Columns("*,Auto",
            Hint("新連結所在磁碟須使用 NTFS，上層資料夾須已存在。刪除連結本身不會刪除來源資料夾內的實體檔案。"),
            WithMargin(create, new Thickness(16, 0, 0, 0)));
        footerBar.VerticalAlignment = VerticalAlignment.Center;
        fields.Children.Add(footerBar);

        var mainCard = Card(Column(Scale.Regular,
            Row(12, IconTile.Solid(Icons.Link, "TilePurple", 36),
                Column(2, Label("建立 NTFS 資料夾連結（Folder Junction）", Scale.Section, FontWeight.SemiBold),
                    Hint("在另一個磁碟或路徑開啟同一個實體資料夾，例如將大型遊戲或素材庫移至 D 槽並保留 C 槽原路徑相容。"))),
            Rule(),
            fields), new Thickness(Scale.Large));

        var items = new List<Control> { mainCard };
        if (!allowed)
        {
            var modeNote = new Notice();
            modeNote.Show("Idle", preview ? "目前為介面預覽模式，建立 NTFS 連結按鈕已停用；在 Windows 實機執行時可直接建立。" : "NTFS 資料夾連結僅支援在 Windows 系統上建立。");
            items.Add(modeNote);
        }
        items.Add(status);

        var content = Column(Scale.Medium, items.ToArray());
        content.MaxWidth = 860;
        content.HorizontalAlignment = HorizontalAlignment.Left;
        content.Margin = new Thickness(0, Scale.Small, 0, Scale.Large);
        return new ScrollViewer { Content = content, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    }
}

internal sealed class FileAuditView : IDisposable
{
    internal Control View { get; }
    readonly Window owner;
    readonly bool signatures;
    readonly List<FileAuditEntry> allResults = new();
    readonly ObservableCollection<FileAuditEntry> results = new();
    readonly TextBox path = new(), expected = new() { Watermark = "貼上官方預期 SHA-256（選填，單一檔案即時比對）", MaxLength = 128 };
    readonly CheckBox recursive = new() { Content = "包含子資料夾", IsChecked = true };
    readonly ListBox list = new() { SelectionMode = SelectionMode.Single, Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
    readonly TextBlock summary = Hint("");
    readonly StatusPill matchPill = new("選填比對", Scale.Caption);
    readonly SelectableTextBlock detail = new() { FontSize = Scale.Secondary, TextWrapping = TextWrapping.Wrap, FontFamily = new FontFamily(Palette.MonoStack) };
    readonly Border detailCard;
    readonly Notice notice = new();
    readonly Button start, cancel, save, copyHash;
    readonly List<(string Key, Button Btn)> filterButtons = new();
    string activeFilter = "all";
    readonly StackPanel inputs;
    CancellationTokenSource? scan;
    bool disposed, exporting;
    int passed, attention;

    internal FileAuditView(Window owner, bool signatures)
    {
        this.owner = owner;
        this.signatures = signatures;
        path.Watermark = signatures ? "輸入或拖放資料夾完整路徑…" : "輸入或拖放檔案／資料夾完整路徑…";
        path.InnerLeftContent = WithMargin(Icons.Make(signatures ? Icons.Folder : Icons.Hash, 14, "Muted"), new Thickness(8, 0, 0, 0));
        AutomationProperties.SetName(path, signatures ? "EXE 資料夾路徑" : "SHA-256 檔案或資料夾路徑");
        AutomationProperties.SetName(expected, "預期 SHA-256");

        var pickFolder = Action("選擇資料夾…", async () => await PickAsync(folder: true));
        var pathRow = signatures
            ? Columns("*,Auto", path, WithMargin(pickFolder, new Thickness(8, 0, 0, 0)))
            : Columns("*,Auto,Auto", path,
                WithMargin(Action("選擇檔案…", async () => await PickAsync(folder: false)), new Thickness(8, 0, 0, 0)),
                WithMargin(pickFolder, new Thickness(6, 0, 0, 0)));

        var expectedRow = Columns("*,Auto", expected, WithMargin(matchPill, new Thickness(10, 0, 0, 0)));
        expectedRow.VerticalAlignment = VerticalAlignment.Center;

        inputs = signatures
            ? Column(Scale.Small, pathRow)
            : Column(Scale.Small, pathRow, expectedRow);

        start = Action(signatures ? "檢查簽章" : "計算 SHA-256", Start, signatures ? Icons.Shield : Icons.Hash, primary: true);
        cancel = Action("取消掃描", () => { scan?.Cancel(); summary.Text = "正在取消…"; cancel!.IsEnabled = false; });
        save = Action("匯出 CSV…", Save);
        copyHash = Action("複製 SHA-256", CopyHash, Icons.Copy);
        copyHash.IsVisible = !signatures;

        var tools = Columns("*,Auto",
            Row(Scale.Medium, start, cancel, recursive),
            Row(Scale.Snug, copyHash, save));

        var filterStrip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (var (key, title) in new[] { ("all", "全部"), ("ok", signatures ? "簽章有效" : "通過"), ("warn", "待查看") })
        {
            var k = key;
            var btn = Action(title, () => { activeFilter = k; SyncFilterButtons(); RebuildVisible(); });
            btn.Height = 26;
            btn.Padding = new Thickness(10, 0);
            filterButtons.Add((k, btn));
            filterStrip.Children.Add(btn);
        }
        SyncFilterButtons();

        list.ItemsSource = results;
        list.ItemTemplate = new FuncDataTemplate<FileAuditEntry>((entry, _) =>
        {
            if (entry == null) return new Border();
            var pill = new StatusPill(entry.Status, Scale.Caption);
            pill.Set(entry.Tone == "Muted" ? "Idle" : entry.Tone, entry.Status);
            var row = Columns("Auto,*,Auto",
                Icons.Make(signatures ? Icons.Executable : Icons.Hash, 15, entry.Tone == "Ok" ? "Ok" : entry.Tone == "Error" ? "Error" : "Muted"),
                WithMargin(Label(entry.Path, Scale.Body), new Thickness(8, 0, 12, 0)),
                pill);
            foreach (var c in row.Children) c.VerticalAlignment = VerticalAlignment.Center;
            row.Margin = new Thickness(12, 6);
            ToolTip.SetTip(row, entry.Path + (entry.Hash.Length > 0 ? "\nSHA-256: " + entry.Hash : ""));
            return new Border { Child = row, BorderThickness = new Thickness(0, 0, 0, 1) }.Res(Border.BorderBrushProperty, "Line");
        });

        detail.Res(SelectableTextBlock.ForegroundProperty, "Ink");
        detailCard = SubCard(Column(4,
            Label("選取項目詳細資訊", Scale.Caption, FontWeight.SemiBold, "Subtle"),
            new ScrollViewer { MaxHeight = 88, Content = detail, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled }),
            new Thickness(12, 8));
        detailCard.Margin = new Thickness(0, Scale.Small, 0, 0);
        detailCard.IsVisible = false;

        list.SelectionChanged += (_, _) =>
        {
            if (list.SelectedItem is FileAuditEntry entry)
            {
                detail.Text = string.Join('\n', new[] { entry.Path, entry.Hash.Length > 0 ? "SHA-256: " + entry.Hash : "", entry.Detail }.Where(value => value.Length > 0));
            }
            else detail.Text = "";
            detailCard.IsVisible = !string.IsNullOrEmpty(detail.Text);
            Refresh();
        };

        var hint = signatures
            ? "批次驗證 Windows Authenticode 數位簽章（含內嵌與系統目錄簽章），支援直接拖放資料夾。"
            : "計算單一檔案或整個資料夾的 SHA-256 雜湊值，支援直接拖放檔案／資料夾並即時比對預期值。";

        var topCard = Card(Column(Scale.Small,
            Row(10, IconTile.Solid(signatures ? Icons.Executable : Icons.Hash, signatures ? "TileBlue" : "TileGreen", 30),
                Hint(hint, "Ink", Scale.Body)),
            inputs,
            tools), new Thickness(Scale.Regular, Scale.Medium));
        topCard.Margin = new Thickness(0, Scale.Small, 0, Scale.Small);

        var statusRow = Columns("*,Auto", summary, filterStrip);
        statusRow.Margin = new Thickness(2, 0, 2, Scale.Snug);
        foreach (var c in statusRow.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var tableHeader = new Border
        {
            Padding = new Thickness(12, 7), BorderThickness = new Thickness(0, 0, 0, 1),
            Child = Columns("*,Auto", Label("檔案路徑", Scale.Secondary, FontWeight.SemiBold, "Muted"), Label("核對狀態", Scale.Secondary, FontWeight.SemiBold, "Muted"))
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "LineStrong");

        var emptyHint = EmptyState.Make(signatures ? Icons.Executable : Icons.Hash,
            signatures ? "選擇或拖放資料夾以檢查 EXE 數位簽章" : "選擇或拖放檔案／資料夾以計算 SHA-256",
            signatures && !OperatingSystem.IsWindows() ? "Authenticode 批次驗證需在 Windows 環境執行。" : "掃描結果可依狀態篩選，或一鍵匯出為 CSV 報表。");
        var listBody = new Grid { Children = { emptyHint, list } };
        results.CollectionChanged += (_, _) => emptyHint.IsVisible = results.Count == 0;

        var tableCard = Card(Rows("Auto,*", tableHeader, listBody), new Thickness(0));
        tableCard.ClipToBounds = true;

        var root = Rows("Auto,Auto,Auto,*,Auto", topCard, WithMargin(notice, new Thickness(0, 0, 0, Scale.Snug)), statusRow, tableCard, detailCard);
        DragDrop.SetAllowDrop(root, true);
        root.AddHandler(DragDrop.DragOverEvent, (_, e) =>
        {
            e.DragEffects = scan == null && e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;
        });
        root.AddHandler(DragDrop.DropEvent, (_, e) =>
        {
            if (scan != null) return;
            var dropped = e.DataTransfer.TryGetFiles()?.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(dropped)) path.Text = dropped;
        });

        View = root;
        path.TextChanged += (_, _) => Refresh();
        expected.TextChanged += (_, _) => UpdateExpectedMatchPill();
        Summarize("就緒");
        Refresh();
    }

    void SyncFilterButtons()
    {
        foreach (var (k, btn) in filterButtons)
        {
            var on = k == activeFilter;
            btn.Res(Button.BackgroundProperty, on ? "PrimaryFill" : "Field");
            btn.Res(Button.BorderBrushProperty, on ? "Transparent" : "Stroke");
            if (btn.Content is TextBlock lbl)
                lbl.Res(TextBlock.ForegroundProperty, on ? "PrimaryInk" : "Ink");
        }
    }

    void RebuildVisible()
    {
        results.Clear();
        foreach (var item in allResults)
        {
            if (activeFilter == "ok" && item.Tone != "Ok") continue;
            if (activeFilter == "warn" && item.Tone == "Ok") continue;
            results.Add(item);
        }
    }

    void UpdateExpectedMatchPill()
    {
        if (signatures) return;
        var exp = (expected.Text ?? "").Trim();
        if (exp.Length == 0) { matchPill.Set("Idle", "選填比對"); return; }
        if (exp.Length != 64 || !exp.All(Uri.IsHexDigit)) { matchPill.Set("Warn", $"已輸入 {exp.Length}/64 字元"); return; }
        if (allResults.Count == 1 && allResults[0].Hash.Length == 64)
        {
            var matched = string.Equals(allResults[0].Hash, exp, StringComparison.OrdinalIgnoreCase);
            matchPill.Set(matched ? "Ok" : "Error", matched ? "雜湊完全一致" : "與預期值不符");
        }
        else matchPill.Set("Busy", "掃描後自動核對");
    }

    void Refresh()
    {
        var busy = scan != null;
        inputs.IsEnabled = !busy;
        recursive.IsEnabled = !busy;
        start.IsEnabled = !busy && !exporting && !string.IsNullOrWhiteSpace(path.Text) && (!signatures || OperatingSystem.IsWindows());
        cancel.IsVisible = busy;
        cancel.IsEnabled = busy && !scan!.IsCancellationRequested;
        save.IsEnabled = !busy && !exporting && allResults.Count > 0;
        copyHash.IsEnabled = list.SelectedItem is FileAuditEntry { Hash.Length: > 0 };
        UpdateExpectedMatchPill();
    }

    async Task PickAsync(bool folder)
    {
        try
        {
            var picked = folder
                ? (await owner.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "選擇資料夾" })).FirstOrDefault()?.TryGetLocalPath()
                : (await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "選擇檔案" })).FirstOrDefault()?.TryGetLocalPath();
            if (!disposed && !string.IsNullOrEmpty(picked))
            {
                if (folder) expected.Text = "";
                path.Text = picked;
            }
        }
        catch (Exception e) { if (!disposed) notice.Show("Error", "無法開啟選擇器。" + e.Message); }
    }

    async void Start()
    {
        if (scan != null || disposed) return;
        var input = path.Text?.Trim() ?? "";
        var digest = signatures ? "" : expected.Text?.Trim() ?? "";
        var children = recursive.IsChecked == true;
        using var cts = new CancellationTokenSource();
        scan = cts;
        allResults.Clear();
        results.Clear();
        list.SelectedItem = null;
        passed = attention = 0;
        notice.Hide();
        summary.Text = "正在掃描…";
        Refresh();
        try
        {
            await Task.Run(() => FileAudit.ScanAsync(input, signatures, children, digest, ReportAsync, cts.Token));
            if (!disposed)
            {
                Summarize(cts.IsCancellationRequested ? "已取消" : allResults.Count == 0 ? "未找到符合的檔案" : "掃描完成");
                if (results.Count == 1) list.SelectedIndex = 0;
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            if (!disposed) Summarize("已取消");
        }
        catch (Exception e)
        {
            if (!disposed) { Summarize("掃描未完成"); notice.Show("Error", e.Message); }
        }
        finally
        {
            scan = null;
            if (!disposed) Refresh();
        }
    }

    async Task ReportAsync(IReadOnlyList<FileAuditEntry> batch) => await Dispatcher.UIThread.InvokeAsync(() =>
    {
        if (disposed) return;
        foreach (var entry in batch)
        {
            allResults.Add(entry);
            if (entry.Tone == "Ok") passed++; else attention++;
            if ((activeFilter == "all") || (activeFilter == "ok" && entry.Tone == "Ok") || (activeFilter == "warn" && entry.Tone != "Ok"))
                results.Add(entry);
        }
        if (scan?.IsCancellationRequested == false) Summarize("正在掃描");
        UpdateExpectedMatchPill();
    }, DispatcherPriority.Background);

    void Summarize(string phase) => summary.Text = $"{phase} · {(signatures ? "有效" : "完成")} {passed:N0} 項 · 待查看 {attention:N0} 項";

    async void CopyHash()
    {
        if (list.SelectedItem is not FileAuditEntry { Hash.Length: > 0 } entry || owner.Clipboard is not { } clipboard) return;
        try { await clipboard.SetTextAsync(entry.Hash); if (!disposed) notice.Show("Ok", "已複製 SHA-256。"); }
        catch (Exception e) { if (!disposed) notice.Show("Error", "無法複製。" + e.Message); }
    }

    async void Save()
    {
        if (scan != null || exporting || disposed || allResults.Count == 0) return;
        exporting = true;
        Refresh();
        try
        {
            var output = await owner.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "匯出檢查結果", SuggestedFileName = signatures ? "exe-signatures.csv" : "sha256.csv",
                DefaultExtension = "csv", FileTypeChoices = [new FilePickerFileType("CSV") { Patterns = ["*.csv"] }]
            });
            if (output == null || disposed) return;
            var snapshot = allResults.ToArray();
            await using var stream = await output.OpenWriteAsync();
            if (stream.CanSeek) stream.SetLength(0);
            await using (var writer = new StreamWriter(stream, new UTF8Encoding(true), leaveOpen: true))
            {
                await writer.WriteLineAsync("路徑,狀態,SHA-256,詳細資料");
                foreach (var entry in snapshot)
                    await writer.WriteLineAsync(string.Join(',', Csv(entry.Path), Csv(entry.Status), Csv(entry.Hash), Csv(entry.Detail))).ConfigureAwait(false);
            }
            await Dispatcher.UIThread.InvokeAsync(() => { if (!disposed) notice.Show("Ok", "已匯出 " + snapshot.Length.ToString("N0") + " 項結果。"); });
        }
        catch (Exception e)
        {
            await Dispatcher.UIThread.InvokeAsync(() => { if (!disposed) notice.Show("Error", "無法匯出。" + e.Message); });
        }
        finally
        {
            await Dispatcher.UIThread.InvokeAsync(() => { exporting = false; if (!disposed) Refresh(); });
        }
    }

    static string Csv(string value)
    {
        var leading = value.TrimStart();
        if (leading.Length > 0 && "=+-@".Contains(leading[0])) value = "'" + value;
        return '"' + value.Replace("\"", "\"\"") + '"';
    }

    public void Dispose() { disposed = true; scan?.Cancel(); }
}
