using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    const string SSHInstaller = "OpenSSH-Win64-v10.4.0.0.msi";
    sealed record SSHAccount(string SID, string Name) { public override string ToString() => Name; }
    StackPanel sshKeys = null!, sshServiceActions = null!, sshInstallOptions = null!;
    TextBlock sshState = null!, sshNetwork = null!, sshScope = null!, sshActivity = null!, sshDialText = null!;
    Border sshNetworkBar = null!;
    StatusPill sshServicePill = null!, sshStartupPill = null!;
    TextBox sshInput = null!;
    ComboBox sshAccounts = null!;
    Notice sshProblem = null!;
    Button sshImport = null!, sshFile = null!, sshRefresh = null!, sshLockRetry = null!;
    ToggleSwitch sshLockToggle = null!;
    StatusPill sshLockStatus = null!;
    bool sshLockConfigured, sshLockVerified, sshStatusKnown;
    DispatcherTimer? sshTimer;
    string sshPendingID = "", sshPendingAction = "";
    bool sshBusy, sshRendering, sshLoaded, sshInstalled;
    JsonElement sshSnapshot;
    readonly ToggleSwitch sshQuickToggle = Switch();
    readonly TextBlock sshQuickStatus = Label(Program.Preview ? "尚未讀取" : "讀取中…", Scale.Caption, key: "Muted");
    bool sshRunning, syncingSSHQuick;
    string SSHSID => (sshAccounts?.SelectedItem as SSHAccount)?.SID ?? "";
    string SSHAccountName => (sshAccounts?.SelectedItem as SSHAccount)?.Name is { Length: > 0 } n ? n : "Administrator";

    void SyncSSHQuick()
    {
        syncingSSHQuick = true;
        sshQuickToggle.IsChecked = sshInstalled && sshRunning;
        syncingSSHQuick = false;
        sshQuickToggle.IsEnabled = !sshBusy && (preview || sshLoaded || sshStatusKnown || sshInstalled);
        sshQuickStatus.Text = sshBusy && !sshStatusKnown && !sshInstalled ? "讀取中…"
            : sshBusy ? "正在切換…"
            : !sshStatusKnown && !sshInstalled && !preview ? "尚未讀取"
            : !sshInstalled ? "尚未安裝（點擊查看）" : sshRunning ? "執行中 · TCP 22" : "已停止";
        sshQuickStatus.Res(TextBlock.ForegroundProperty, sshInstalled && sshRunning ? "Ok" : "Muted");
    }

    void ToggleSSHQuick()
    {
        if (syncingSSHQuick) return;
        if (preview) { sshInstalled = true; sshRunning = sshQuickToggle.IsChecked == true; SyncSSHQuick(); return; }
        if (!sshInstalled) { SyncSSHQuick(); OpenSecurity(OpenSSHTab); return; }
        if (sshRunning) {
            AppWindow.Confirm(this, "停止 OpenSSH 服務？", "新的 SSH 登入將無法建立，現有連線也可能中斷。",
                "停止服務", () => SSHRequest("openssh-stop"), cancel: SyncSSHQuick);
        } else {
            SSHRequest("openssh-start");
        }
    }

    Control OpenSSHPanel()
    {
        sshRendering = sshLoaded = false;
        if (!sshBusy) sshPendingID = sshPendingAction = "";
        sshKeys = new() { Spacing = 6 };
        sshServiceActions = new() { Orientation = Orientation.Horizontal, Spacing = Scale.Small };
        sshState = Label(sshStatusKnown || sshInstalled
            ? (!sshInstalled ? "OpenSSH Server · 尚未安裝" : sshRunning ? "OpenSSH Server · 執行中" : "OpenSSH Server · 已停止")
            : "尚未讀取 OpenSSH 狀態", Scale.Title2, FontWeight.SemiBold);
        sshServicePill = new StatusPill(sshInstalled ? (sshRunning ? "執行中 · TCP 22" : "已停止") : "尚未讀取", Scale.Caption);
        sshServicePill.Set(sshInstalled && sshRunning ? "Ok" : "Idle");
        sshStartupPill = new StatusPill("手動啟動", Scale.Caption) { IsVisible = false };

        sshDialText = Label($"ssh {SSHAccountName}@{WindowsHostIp}", Scale.Secondary, FontWeight.Medium, "Accent");
        sshDialText.FontFamily = new FontFamily(Palette.MonoStack);
        var dialChip = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(10, 3), BorderThickness = new Thickness(1),
            Cursor = new Cursor(StandardCursorType.Hand), HorizontalAlignment = HorizontalAlignment.Left,
            Child = Row(6, Icons.Make(Icons.Terminal, 13, "Accent"), sshDialText, Icons.Make(Icons.Copy, 12, "Accent"))
        }.Res(Border.BackgroundProperty, "AccentSoft").Res(Border.BorderBrushProperty, "Stroke");
        ToolTip.SetTip(dialChip, "點擊複製 Mac 終端機 SSH 連線指令");
        dialChip.PointerPressed += (_, e) =>
        {
            if (e.GetCurrentPoint(dialChip).Properties.IsLeftButtonPressed)
            {
                Copy(sshDialText.Text ?? $"ssh {WindowsHostIp}", "SSH 連線指令");
                e.Handled = true;
            }
        };

        sshActivity = Hint("");
        sshNetwork = Hint("", "Ink", Scale.Caption);
        sshNetworkBar = SubCard(Row(8, Icons.Make(Icons.Globe, 14, "Muted"), sshNetwork), new Thickness(12, 7));
        sshNetworkBar.IsVisible = false;

        sshScope = Hint("選擇 Windows 本機帳戶後，查看它實際使用的授權公鑰。", "Muted", Scale.Caption);
        sshProblem = new();
        sshAccounts = new() { MinWidth = 220, HorizontalAlignment = HorizontalAlignment.Stretch };
        sshAccounts.SelectionChanged += (_, _) =>
        {
            sshDialText.Text = $"ssh {SSHAccountName}@{WindowsHostIp}";
            if (!sshRendering && !sshBusy) SSHRequest("openssh-refresh");
        };
        sshInput = new() { AcceptsReturn = true, MaxLength = 16 << 10, Height = 64, Watermark = "貼上 Mac 的 .pub 公鑰內容（例如 ssh-ed25519 AAAA… user@MacBook）", TextWrapping = TextWrapping.Wrap, FontFamily = new FontFamily(Palette.MonoStack) };
        sshInput.TextChanged += (_, _) => SSHControls();
        sshImport = Action("匯入公鑰", () => SSHRequest("openssh-import", publicKey: sshInput.Text ?? ""), Icons.Plus, primary: true);
        sshFile = Action("選擇 .pub 檔案", PickSSHPublicKey, Icons.Folder);
        sshRefresh = Action("重新整理", () => SSHRequest("openssh-refresh"), Icons.Retry);
        sshLockToggle = Switch();
        Avalonia.Automation.AutomationProperties.SetName(sshLockToggle, "僅限 USB Mac（每次連線確認）");
        sshLockToggle.IsCheckedChanged += (_, _) => {
            if (sshRendering || sshBusy || !sshStatusKnown) return;
            if ((sshLockToggle.IsChecked == true) != sshLockConfigured) ConfirmSSHLock();
        };
        sshLockRetry = Action("重試鎖定", () => SSHRequest("openssh-lock-usb"));
        sshLockStatus = new StatusPill("尚未讀取", Scale.Caption);
        var lockControls = SubCard(Column(4,
            Columns("*,Auto", Row(8, Icons.Make(Icons.Shield, 15, "Accent"), Label("僅限 USB Mac（每次連線確認）", Scale.Body, FontWeight.SemiBold), sshLockToggle, sshLockStatus), sshLockRetry),
            Hint("開啟後：非 USB 來源一律封鎖；來自已授權 USB Mac 的每次新 SSH 連線都會彈窗並經 UAC 確認，既有連線維持不斷線。", "Muted", Scale.Caption)), new Thickness(12, 8));

        var installOnline = Action("線上安裝", () => SSHConfirmInstall("openssh-install-online"));
        var installOffline = Action("離線安裝…", PickSSHInstaller);
        var downloadInstall = Action("下載官方安裝包並安裝", () => SSHConfirmInstall("openssh-install-download"));
        var installers = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var button in new[] { installOnline, installOffline, downloadInstall }) { button.Margin = new Thickness(0, 0, Scale.Small, Scale.Small); installers.Children.Add(button); }
        var help = Hint("線上安裝使用 Windows Update。離線安裝支援官方 OpenSSH 10.4.0.0p1-Preview（x64）MSI；會核對 SHA-256 與 Microsoft 簽章。", "Muted", Scale.Caption);
        sshInstallOptions = Column(Scale.Small, installers, help);

        var serviceHead = Columns("Auto,*,Auto",
            IconTile.Solid(Icons.Terminal, "TileGreen", 36),
            WithMargin(Column(4, Row(8, sshState, sshServicePill, sshStartupPill), dialChip), new Thickness(12, 0)),
            Row(8, sshServiceActions, sshRefresh));
        foreach (var c in serviceHead.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var serviceCard = Card(Column(10,
            serviceHead, sshActivity, lockControls, sshNetworkBar, sshInstallOptions), new Thickness(16, 12));

        var keysHead = Columns("Auto,*,Auto",
            IconTile.Solid(Icons.Key, "TileBlue", 30),
            WithMargin(Column(1,
                Label("Windows 帳戶與授權公鑰", Scale.Section, FontWeight.SemiBold),
                Label("管理所選帳戶的 authorized_keys（私鑰始終保留在連線裝置上）", Scale.Caption, key: "Muted")), new Thickness(10, 0)),
            sshAccounts);
        sshAccounts.Width = 220;
        foreach (var c in keysHead.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var importFooter = Columns("*,Auto",
            Hint("支援為公鑰自動寫入 Mac USB 來源限制（10.6.9.2）；匯入後請在 Mac 終端機測試登入。", "Subtle", Scale.Caption),
            Row(Scale.Small, sshFile, sshImport));
        importFooter.ColumnSpacing = 12;
        foreach (var c in importFooter.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var keysCard = Card(Column(10,
            keysHead,
            sshScope,
            sshKeys,
            Rule(),
            sshInput,
            importFooter), new Thickness(16, 12));

        var content = Column(Scale.Medium, serviceCard, keysCard, sshProblem);
        content.Margin = new Thickness(0, 6, 0, Scale.Large);
        if (sshSnapshot.ValueKind == JsonValueKind.Object)
            RenderOpenSSHSnapshot(sshSnapshot, clearInput: false, autoFetchKeys: false);
        else
            SSHControls();
        return new ScrollViewer { Content = content, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
    }

    readonly Queue<(JsonElement Data, DateTimeOffset Expires)> sshRequests = new();
    readonly Dictionary<string, DateTimeOffset> sshSeen = new(StringComparer.Ordinal);
    Window? sshPrompt;

    void ShowSSHRequest(JsonElement message)
    {
        if (!message.TryGetProperty("request", out var request) || request.ValueKind != JsonValueKind.Object ||
            !DateTimeOffset.TryParse(Text(request, "expires_at"), out var expires) || expires <= DateTimeOffset.UtcNow ||
            !Guid.TryParseExact(Text(request, "request_id"), "B", out _) || sshRequests.Count >= 16) return;
        foreach (var key in sshSeen.Keys.Where(k => sshSeen[k] <= DateTimeOffset.UtcNow).ToArray()) sshSeen.Remove(key);
        if (!sshSeen.TryAdd(Text(request, "request_id"), expires)) return;
        sshRequests.Enqueue((request.Clone(), expires));
        NextSSHRequest();
    }

    void NextSSHRequest()
    {
        if (sshPrompt != null) return;
        while (sshRequests.TryPeek(out var pending) && pending.Expires <= DateTimeOffset.UtcNow)
            sshRequests.Dequeue();
        if (!sshRequests.TryDequeue(out var item)) return;
        var request = item.Data;
        var id = Text(request, "request_id");
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        var uacCancel = new CancellationTokenSource();
        var answered = false;
        var verifyingUAC = false;
        Window? dialog = null;
        void Reply(string decision)
        {
            if (answered || item.Expires <= DateTimeOffset.UtcNow) return;
            answered = true;
            if (!preview)
                DesktopClient.SendRaw(JsonSerializer.Serialize(new { action = "openssh-decide", id, request_id = Guid.NewGuid().ToString("N"), decision }));
        }
        void Decide(string decision)
        {
            Reply(decision);
            dialog!.Close();
        }
        var remote = Text(request, "remote");
        var local = Text(request, "local");
        var remainingSeconds = () => Math.Max(0, (int)Math.Ceiling((item.Expires - DateTimeOffset.UtcNow).TotalSeconds));
        var countdown = Hint($"剩餘 {remainingSeconds()} 秒 · 預設保持封鎖", "Muted", Scale.Caption);
        var uacStatus = Hint("點擊「允許本次連線」後將拉起 Windows UAC 安全桌面進行管理員確認；通過後開放 30 秒供本次 SSH 完成交握。", "Muted", Scale.Caption);
        uacStatus.TextWrapping = TextWrapping.Wrap;
        Button? denyButton = null, allowButton = null;
        async void AllowWithUAC()
        {
            if (verifyingUAC || answered) return;
            if (preview) { Decide("allow"); return; }
            verifyingUAC = true;
            denyButton!.IsEnabled = allowButton!.IsEnabled = false;
            uacStatus.Text = "正在等待 Windows UAC 管理員確認…";
            uacStatus.Res(TextBlock.ForegroundProperty, "Busy");
            var confirmed = await WindowsUAC.RequestConfirmationAsync(uacCancel.Token);
            verifyingUAC = false;
            if (sshPrompt != dialog || answered) return;
            if (item.Expires <= DateTimeOffset.UtcNow) { dialog!.Close(); return; }
            if (confirmed)
            {
                Decide("allow");
                return;
            }
            denyButton.IsEnabled = allowButton.IsEnabled = true;
            uacStatus.Text = "未通過 Windows UAC 確認，已保持封鎖。";
            uacStatus.Res(TextBlock.ForegroundProperty, "Warn");
            denyButton.Focus();
        }
        denyButton = Action("拒絕", () => Decide("deny"));
        allowButton = Action("允許本次連線", AllowWithUAC, primary: true);
        var buttons = Row(8, denyButton, allowButton);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        var headingText = Label("收到新的 SSH 連線請求", Scale.Title, FontWeight.SemiBold);
        headingText.TextWrapping = TextWrapping.Wrap;
        var heading = Columns("Auto,*", Icons.Make(Icons.Shield, 20, "Warn"), headingText);
        heading.ColumnSpacing = 10;
        foreach (Control c in heading.Children) c.VerticalAlignment = VerticalAlignment.Center;
        dialog = sshPrompt = AppWindow.Dialog("SSH 安全確認", 520,
            Column(12, heading, SubCard(Label($"{remote} → {local} · TCP 22", Scale.Body, FontWeight.SemiBold), new Thickness(12, 8)),
                uacStatus, Columns("*,Auto", countdown, buttons)), topmost: true);
        dialog.Opened += (_, _) => {
            denyButton.Focus();
            if (!preview) WindowsUAC.AlertPrompt(dialog);
        };
        dialog.Closed += (_, _) => {
            timer.Stop();
            uacCancel.Cancel();
            uacCancel.Dispose();
            Reply("deny");
            sshPrompt = null;
            NextSSHRequest();
        };
        timer.Tick += (_, _) => {
            var left = remainingSeconds();
            countdown.Text = $"剩餘 {left} 秒 · 預設保持封鎖";
            if (left <= 0) dialog.Close();
        };
        timer.Start();
        if (IsVisible) dialog.Show(this); else dialog.Show();
    }

    void SyncSSHLockToggle()
    {
        if (sshLockToggle == null) return;
        var previous = sshRendering;
        sshRendering = true;
        sshLockToggle.IsChecked = sshLockConfigured;
        sshRendering = previous;
    }

    void ConfirmSSHLock()
    {
        if (securityWindow == null || sshBusy || !sshStatusKnown) { SyncSSHLockToggle(); return; }
        if (sshLockConfigured)
        {
            AppWindow.Confirm(securityWindow.Owner, "解除 USB Mac 鎖定？",
                "解除後，SSH 可能接受 Windows 防火牆目前允許的其他網路來源，且不再逐次彈窗詢問。",
                "解除鎖定", () => SSHRequest("openssh-unlock-usb"), cancel: SyncSSHLockToggle);
        }
        else
        {
            AppWindow.Confirm(securityWindow.Owner, "僅允許 USB Mac 並逐次確認連線？",
                "鎖定作用於 OpenSSH TCP 22：非 USB 來源一律封鎖；來自已授權 USB Mac 的每次新 SSH 連線都會彈窗確認，既有連線維持不斷線。",
                "開啟鎖定", () => SSHRequest("openssh-lock-usb"), cancel: SyncSSHLockToggle);
        }
    }

    void SSHConfirmInstall(string action, string path = "")
    {
        if (securityWindow == null || sshBusy) return;
        var message = action == "openssh-install-online"
            ? "透過 Windows Update 下載並安裝 OpenSSH Server，需要網際網路。Windows 可能建立 SSH 防火牆規則。"
            : "安裝 Microsoft 官方 OpenSSH 10.4.0.0p1-Preview（x64）。安裝程式可能啟動 SSH 並設定防火牆；SSH 的可連線範圍取決於 Windows 現有設定。";
        AppWindow.Confirm(securityWindow.Owner, "安裝 OpenSSH Server？", message, "安裝", () => SSHRequest(action, path: path));
    }

    async void PickSSHInstaller()
    {
        if (securityWindow == null || sshBusy) return;
        var owner = securityWindow;
        try {
            var files = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "選擇 " + SSHInstaller, AllowMultiple = false,
                FileTypeFilter = new[] { new FilePickerFileType("OpenSSH 官方安裝包") { Patterns = new[] { "*.msi" } } } });
            var path = files.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(path) && securityWindow == owner) SSHConfirmInstall("openssh-install-offline", path);
        } catch { if (securityWindow == owner) sshProblem.Show("Warn", "無法開啟安裝包選擇器。"); }
    }

    async void PickSSHPublicKey()
    {
        if (securityWindow == null || sshBusy || !sshLoaded) return;
        var owner = securityWindow;
        try {
            var files = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "選擇 SSH 公鑰", AllowMultiple = false,
                FileTypeFilter = new[] { new FilePickerFileType("SSH 公鑰") { Patterns = new[] { "*.pub" } } } });
            if (files.FirstOrDefault() is not { } file || securityWindow != owner) return;
            await using var stream = await file.OpenReadAsync();
            var bytes = new byte[(16 << 10) + 1]; var length = 0;
            while (length < bytes.Length) { var n = await stream.ReadAsync(bytes.AsMemory(length)); if (n == 0) break; length += n; }
            if (length > 16 << 10) throw new InvalidOperationException("公鑰檔案超過 16 KB。");
            var text = new UTF8Encoding(false, true).GetString(bytes, 0, length);
            if (text.Contains("PRIVATE KEY", StringComparison.Ordinal)) throw new InvalidOperationException("這是私鑰。請選擇 .pub 公鑰檔案。");
            if (securityWindow == owner) sshInput.Text = text;
        } catch (Exception e) { if (securityWindow == owner) sshProblem.Show("Warn", "無法讀取公鑰：" + e.Message); }
    }

    void SSHRequest(string action, string publicKey = "", string id = "", string path = "")
    {
        if (sshBusy) return;
        if (securityWindow == null && action is not ("openssh-refresh" or "openssh-start" or "openssh-stop")) return;
        if (preview) { sshProblem?.Show("Busy", "介面預覽，不會執行系統操作。"); return; }
        if (action == "openssh-import" && Encoding.UTF8.GetByteCount(publicKey) > 16 << 10) { sshProblem?.Show("Warn", "一次最多匯入 16 KB 公鑰，請分批匯入。"); return; }
        var requestID = Guid.NewGuid().ToString("N");
        var body = JsonSerializer.Serialize(new { action, request_id = requestID, username = SSHSID, public_key = publicKey, id, path });
        if (Encoding.UTF8.GetByteCount(body) >= 32768) { sshProblem?.Show("Warn", "公鑰內容過長，請縮短注釋或分批匯入。"); return; }
        sshBusy = true; sshProblem?.Hide();
        sshPendingID = requestID; sshPendingAction = action;
        sshTimer?.Stop(); sshTimer = new() { Interval = TimeSpan.FromMinutes(11) };
        sshTimer.Tick += (_, _) => { if (sshPendingID == requestID) {
            sshTimer?.Stop(); sshPendingID = sshPendingAction = ""; sshBusy = false; sshLoaded = sshStatusKnown = false;
            sshProblem?.Show("Warn", "OpenSSH 回覆逾時，操作結果尚未確認。請重新整理後再操作。"); SSHControls();
        }};
        sshTimer.Start(); SSHControls();
        DesktopClient.SendRaw(body);
    }

    void SSHControls()
    {
        SyncSSHQuick();
        if (sshAccounts == null || sshImport == null) return;
        sshAccounts.IsEnabled = !sshBusy;
        sshInput.IsEnabled = sshFile.IsEnabled = !sshBusy && sshLoaded;
        sshImport.IsEnabled = !sshBusy && sshLoaded && !string.IsNullOrWhiteSpace(sshInput.Text);
        sshRefresh.IsEnabled = !sshBusy;
        sshLockToggle.IsEnabled = !sshBusy && sshStatusKnown && (sshInstalled || sshLockConfigured);
        SyncSSHLockToggle();
        sshLockRetry.IsVisible = sshStatusKnown && sshInstalled && sshLockConfigured && !sshLockVerified;
        sshLockRetry.IsEnabled = !sshBusy;

        sshServiceActions.IsEnabled = sshKeys.IsEnabled = !sshBusy;
        sshInstallOptions.IsVisible = !sshInstalled;
        sshInstallOptions.IsEnabled = !sshBusy;
        sshActivity.IsVisible = sshBusy;
        sshActivity.Text = sshPendingAction.Contains("install", StringComparison.Ordinal) ? "正在下載或安裝 OpenSSH，可能需要幾分鐘…" : "正在讀取或更新 OpenSSH…";
    }

    void UpdateOpenSSH(JsonElement d)
    {
        var id = Text(d, "request_id"); var action = Text(d, "action");
        if (action == "openssh-decide") {
            if (id != "") ShareRequest(new { action = "ui-result-ack", id, decision = "openssh" });
            return;
        }
        if (id != "" && (id != sshPendingID || action != sshPendingAction) || id == "" && !preview) return;
        sshTimer?.Stop(); sshPendingID = sshPendingAction = ""; sshBusy = false;
        if (id != "") ShareRequest(new { action = "ui-result-ack", id, decision = "openssh" });
        var problem = Text(d, "problem");
        if (problem.Length > 0) sshProblem?.Show("Warn", Friendly.Explain(problem).Message); else sshProblem?.Hide();
        if (!d.TryGetProperty("status", out var s) || s.ValueKind != JsonValueKind.Object) {
            sshLoaded = sshStatusKnown = false;
            SyncSSHQuick();
            if (securityWindow == null || sshState == null) return;
            sshLockStatus.Set("Warn", "鎖定狀態未確認");
            SSHControls();
            return;
        }
        var lockProblem = Text(s, "usb_lock_problem");
        sshStatusKnown = !lockProblem.Contains("SSH_LOCK_STATUS_UNAVAILABLE", StringComparison.Ordinal);
        sshInstalled = s.TryGetProperty("installed", out var installed) && installed.ValueKind == JsonValueKind.True;
        var state = Text(s, "state");
        sshRunning = state == "Running";
        sshSnapshot = s.Clone();
        SyncSSHQuick();
        if (securityWindow == null || sshState == null) return;
        RenderOpenSSHSnapshot(s, clearInput: problem.Length == 0 && action == "openssh-import", autoFetchKeys: problem.Length == 0);
    }

    void RenderOpenSSHSnapshot(JsonElement s, bool clearInput = false, bool autoFetchKeys = true)
    {
        var lockProblem = Text(s, "usb_lock_problem");
        var state = Text(s, "state");
        static bool Flag(JsonElement state, string field) => state.TryGetProperty(field, out var flag) && flag.ValueKind == JsonValueKind.True;
        sshLockConfigured = Flag(s, "usb_only_configured");
        sshLockVerified = Flag(s, "usb_only_locked");
        var permit = Flag(s, "usb_mac_permit");
        sshLockStatus.Set(sshLockVerified ? permit ? "Ok" : "Warn" : sshLockConfigured || !sshStatusKnown ? "Warn" : "Idle",
            sshLockVerified ? permit ? "僅限 USB Mac · 每次連線確認" : "已封鎖 · 等候 USB Mac" : sshLockConfigured || !sshStatusKnown ? "鎖定尚未確認" : "USB Mac 鎖定未啟用");
        if (lockProblem.Length > 0)
            sshProblem?.Show("Warn", Friendly.Explain(lockProblem).Message);

        sshState.Text = !sshInstalled ? "OpenSSH Server · 尚未安裝" : state == "Running" ? "OpenSSH Server · 執行中" : state == "Stopped" ? "OpenSSH Server · 已停止" : "OpenSSH Server · " + state;
        sshServicePill?.Set(!sshInstalled ? "Warn" : state == "Running" ? "Ok" : "Idle",
            !sshInstalled ? "尚未安裝" : state == "Running" ? "執行中 · TCP 22" : "已停止");

        var auto = Text(s, "start_mode") == "Auto";
        if (sshStartupPill != null)
        {
            sshStartupPill.IsVisible = sshInstalled;
            sshStartupPill.Set(auto ? "Accent" : "Idle", auto ? "開機自動啟動" : "手動啟動");
        }

        var listeners = Entries(s, "listen_addresses").Where(a => a.ValueKind == JsonValueKind.String).Select(a => a.GetString()).ToArray();
        var password = s.TryGetProperty("password_auth", out var auth) ? auth.ValueKind switch {
            JsonValueKind.True => "開啟",
            JsonValueKind.False => "關閉",
            _ => "未確認"
        } : "未確認";
        sshNetwork.IsVisible = sshInstalled;
        sshNetworkBar.IsVisible = sshInstalled;
        sshNetwork.Text = $"監聽位址：{(listeners.Length == 0 ? "未確認" : string.Join("、", listeners))}    ·    密碼登入：{password}";

        sshServiceActions.Children.Clear();
        if (sshInstalled) {
            sshServiceActions.Children.Add(Action(state == "Running" ? "停止服務" : "啟動服務", () => {
                if (state == "Running") AppWindow.Confirm(securityWindow!.Owner, "停止 SSH 服務？", "新的 SSH 登入將無法建立，現有連線也可能中斷。", "停止服務", () => SSHRequest("openssh-stop"));
                else SSHRequest("openssh-start");
            }, primary: state != "Running"));
            sshServiceActions.Children.Add(Action(auto ? "改為手動啟動" : "設為開機啟動", () => SSHRequest(auto ? "openssh-manual" : "openssh-automatic")));
        }

        var selected = SSHSID;
        sshRendering = true;
        var accounts = Entries(s, "accounts").Select(a => new SSHAccount(Text(a, "sid"), Text(a, "name"))).ToArray();
        sshAccounts.ItemsSource = accounts;
        sshAccounts.SelectedItem = accounts.FirstOrDefault(a => a.SID == Text(s, "sid")) ?? accounts.FirstOrDefault(a => a.SID == selected) ?? accounts.FirstOrDefault();
        sshRendering = false;
        if (sshDialText != null) sshDialText.Text = $"ssh {SSHAccountName}@{WindowsHostIp}";
        sshLoaded = sshInstalled && Text(s, "sid") != "" && Text(s, "sid") == SSHSID && Text(s, "path") != "";
        var shared = s.TryGetProperty("shared", out var sharedValue) && sharedValue.ValueKind == JsonValueKind.True;
        sshScope.Text = sshLoaded
            ? (shared ? "管理員共用公鑰（變更將影響所有管理員帳戶）：" : "目前帳戶授權公鑰檔案：") + Text(s, "path")
            : "選擇 Windows 本機帳戶，讀取它的公鑰。";

        sshKeys.Children.Clear();
        if (sshLoaded)
        {
            foreach (var key in Entries(s, "keys"))
            {
                var keyID = Text(key, "id");
                var fingerprint = Text(key, "fingerprint");
                var keyType = Text(key, "type");
                var restricted = key.TryGetProperty("restricted", out var value) && value.ValueKind == JsonValueKind.True;
                var remove = Action("刪除", () => AppWindow.Confirm(securityWindow!.Owner, "刪除這項公鑰？",
                    (shared ? "這是管理員共用公鑰，刪除會影響使用它的所有管理員帳戶。\n" : "刪除後，這把公鑰將不能建立新的登入；既有 SSH 工作階段不會因此撤銷。\n") + fingerprint,
                    "刪除公鑰", () => SSHRequest("openssh-delete", id: keyID), danger: true), danger: true);

                var typePill = new Border
                {
                    CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5),
                    Child = Label(keyType, Scale.Footnote, FontWeight.SemiBold, "Muted")
                }.Res(Border.BackgroundProperty, "IdleSoft");

                var badges = Row(6,
                    Icons.Make(Icons.Key, 14, "Accent"),
                    Label(Text(key, "comment") is { Length: > 0 } comment ? comment : keyType, Scale.Body, FontWeight.SemiBold),
                    typePill);

                if (restricted)
                {
                    badges.Children.Add(new Border
                    {
                        CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5),
                        Child = Label("含存取限制 10.6.9.2", Scale.Footnote, FontWeight.SemiBold, "Ok")
                    }.Res(Border.BackgroundProperty, "OkSoft"));
                }

                var fpBlock = new SelectableTextBlock
                {
                    Text = fingerprint, FontSize = Scale.Callout, FontFamily = new FontFamily(Palette.MonoStack), TextWrapping = TextWrapping.Wrap
                }.Res(TextBlock.ForegroundProperty, "Muted");

                var details = Column(3, badges, fpBlock);
                var keyRow = Columns("*,Auto", details, remove);
                foreach (var c in keyRow.Children) c.VerticalAlignment = VerticalAlignment.Center;

                sshKeys.Children.Add(SubCard(keyRow, new Thickness(12, 8)));
                sshKeys.Children.Add(Gap(0));
            }
        }
        if (sshKeys.Children.Count == 0)
            sshKeys.Children.Add(Hint(sshLoaded ? "尚無授權公鑰。可以貼上或選擇 .pub 檔案匯入。" : "尚未讀取公鑰。"));
        if (clearInput) sshInput.Text = "";
        SSHControls();
        if (autoFetchKeys && !preview && sshInstalled && !sshLoaded && SSHSID != "") SSHRequest("openssh-refresh");
    }

    void CloseOpenSSH()
    {
        sshLoaded = false;
        if (sshPendingAction != "openssh-refresh" && sshPendingAction != "openssh-start" && sshPendingAction != "openssh-stop")
        {
            sshTimer?.Stop(); sshPendingID = sshPendingAction = ""; sshBusy = false;
        }
        if (sshInput != null) sshInput.Text = "";
        SyncSSHQuick();
    }
}
