using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    StackPanel gatewayRows = new() { Spacing = 10 };
    TextBlock gatewayState = Hint("USB 連線前將啟用應用程式授權。");
    TextBlock? gatewayDeviceStatus;
    StatusPill? gatewayMacPill, gatewayIPadPill, gatewayAllowSummaryPill, gatewayBlockSummaryPill;
    string gatewayFooterText = "正在讀取 USB 授權…";
    DeviceStatusSnapshot? latestUSBStatus;

    void UpdateGatewayDevices(DeviceStatusSnapshot snapshot)
    {
        latestUSBStatus = snapshot;
        static string CleanTitle(DeviceStatus status, string prefix)
        {
            if (status.Title.Length == 0) return "未連線";
            var t = status.Title;
            if (t.StartsWith(prefix + " 的 ", StringComparison.OrdinalIgnoreCase)) t = t[(prefix.Length + 3)..].Trim();
            else if (t.StartsWith(prefix + "的 ", StringComparison.OrdinalIgnoreCase)) t = t[(prefix.Length + 2)..].Trim();
            else if (t.StartsWith(prefix + " ", StringComparison.OrdinalIgnoreCase)) t = t[(prefix.Length + 1)..].Trim();
            return t;
        }
        static string StatusTone(DeviceStatus s) => s.ConnectionState switch
        {
            DeviceConnectionState.Connected => "Ok",
            DeviceConnectionState.Connecting => "Warn",
            DeviceConnectionState.Error => "Error",
            _ => "Idle"
        };
        if (gatewayMacPill != null)
            gatewayMacPill.Set(StatusTone(snapshot.Mac), "Mac USB · " + CleanTitle(snapshot.Mac, "Mac USB"));
        if (gatewayIPadPill != null)
            gatewayIPadPill.Set(StatusTone(snapshot.IPad), "iPad USB · " + CleanTitle(snapshot.IPad, "iPad"));
        if (gatewayDeviceStatus != null)
        {
            gatewayDeviceStatus.Text = "USB 專線應用程式通訊授權";
        }
    }

    HashSet<string> seenGatewayRequests = new();
    Queue<JsonElement> gatewayRequests = new();
    Window? gatewayPrompt;
    string gatewayPendingID = "", gatewayPendingAction = "";
    DispatcherTimer? gatewayTimer;
    CancellationTokenSource? gatewaySignatureCancellation;
    readonly SemaphoreSlim signatureWorkers = new(2);
    int gatewaySignatureGeneration;

    void CancelGatewaySignatures()
    {
        gatewaySignatureGeneration++;
        gatewaySignatureCancellation?.Cancel();
        gatewaySignatureCancellation?.Dispose();
        gatewaySignatureCancellation = null;
    }

    void CloseGatewayPanel()
    {
        gatewayTimer?.Stop();
        gatewayPendingID = gatewayPendingAction = "";
        CancelGatewaySignatures();
        gatewayDeviceStatus = null;
        gatewayMacPill = gatewayIPadPill = gatewayAllowSummaryPill = gatewayBlockSummaryPill = null;
    }

    async Task CheckGrantSignature(TextBlock label, string path, string hash, int generation, CancellationToken token)
    {
        try
        {
            await signatureWorkers.WaitAsync(token);
            ExecutableSignature signature;
            try { signature = await Task.Run(() => ExecutableSignature.InspectAsync(path, hash, token), token); }
            finally { signatureWorkers.Release(); }
            if (token.IsCancellationRequested || generation != gatewaySignatureGeneration || securityWindow == null) return;
            ShowSignature(label, signature);
        }
        catch (OperationCanceledException) { }
    }

    static void ShowSignature(TextBlock label, ExecutableSignature signature)
    {
        label.Text = signature.Display;
        label.Res(TextBlock.ForegroundProperty, signature.Tone);
    }

    void GatewayRequest(object value)
    {
        if (preview) return;
        var body = JsonSerializer.SerializeToElement(value).EnumerateObject().ToDictionary(p => p.Name, p => (object?)p.Value.Clone());
        var action = ((JsonElement)body["action"]!).GetString() ?? "";
        if (action != "gateway-decide")
        {
            if (securityWindow == null || gatewayPendingID != "") return;
            gatewayPendingID = Guid.NewGuid().ToString("N");
            gatewayPendingAction = action;
            body["request_id"] = gatewayPendingID;
            gatewayState.Text = "正在讀取或更新 USB 授權…";
            var id = gatewayPendingID;
            gatewayTimer?.Stop();
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
            gatewayTimer = timer;
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                if (gatewayPendingID == id)
                {
                    gatewayPendingID = gatewayPendingAction = "";
                    gatewayState.Text = "等待 Windows USB 授權回覆逾時，請重新整理核對。";
                    gatewayFooterText = "USB 授權尚未確認";
                    if (securityTabs?.SelectedIndex == GatewayTab) securityCount.Text = gatewayFooterText;
                }
            };
            timer.Start();
        }
        DesktopClient.SendRaw(JsonSerializer.Serialize(body));
    }

    void ShowGatewayRequest(JsonElement d)
    {
        if (!d.TryGetProperty("request", out var request) || gatewayRequests.Count >= 32) return;
        var id = Text(request, "id");
        if (id.Length != 24 || !seenGatewayRequests.Add(id)) return;
        gatewayRequests.Enqueue(request.Clone());
        NextGatewayRequest();
    }

    void NextGatewayRequest()
    {
        if (gatewayPrompt != null || gatewayRequests.Count == 0) return;
        var r = gatewayRequests.Dequeue();
        var path = Text(r, "path");
        var id = Text(r, "id");
        var remember = new CheckBox { Content = "記住此程式的選擇", IsChecked = false };
        var direction = (Text(r, "direction") == "inbound" ? "接收入站連線" : "發起出站連線") + " · " + Text(r, "protocol") + " · " + Text(r, "remote");
        var signature = Hint("數位簽章：正在驗證…");
        var signatureCancellation = new CancellationTokenSource();
        var signatureToken = signatureCancellation.Token;
        Window? dialog = null;

        async Task CheckSignature()
        {
            try
            {
                var result = await Task.Run(() => ExecutableSignature.InspectAsync(path, Text(r, "sha256"), signatureToken), signatureToken);
                if (signatureToken.IsCancellationRequested || gatewayPrompt != dialog) return;
                ShowSignature(signature, result);
            }
            catch (OperationCanceledException) { }
        }

        bool answered = false;
        void Decide(string decision)
        {
            answered = true;
            GatewayRequest(new { action = "gateway-decide", id, decision, remember = remember.IsChecked == true });
            dialog!.Close();
        }

        var heading = Row(10, new ProgramIconView(path), Label(TaskManagerView.VPNFileName(path) + " 想使用 USB 網路", Scale.Title + 1, FontWeight.SemiBold));
        var buttons = Row(8, Action("阻止", () => Decide("block")), Action("允許", () => Decide("allow"), primary: true));
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        dialog = AppWindow.Dialog("USB 網路連線請求", 530, Column(14,
            heading,
            SubCard(Column(4, Hint(path, "Ink"), Hint(direction, "Muted", Scale.Caption)), new Thickness(12, 8)),
            SubCard(Row(8, Icons.Make(Icons.Shield, 15, "Accent"), signature), new Thickness(12, 8)),
            Hint("連線已被攔截等候確認。允許後，程式需要重試連線。授權只作用於 USB 專線，Windows 其他防火牆規則仍會生效；簽章有效也不會自動放行。"),
            remember,
            buttons), topmost: true);
        gatewayPrompt = dialog;
        dialog.Closed += (_, _) =>
        {
            signatureCancellation.Cancel();
            signatureCancellation.Dispose();
            if (!answered) GatewayRequest(new { action = "gateway-decide", id, decision = "block", remember = false });
            gatewayPrompt = null;
            NextGatewayRequest();
        };
        if (IsVisible) _ = dialog.ShowDialog(this); else dialog.Show();
        if (!preview) _ = CheckSignature(); else signature.Text = "數位簽章：未簽署（介面預覽）";
    }

    string gatewayRevoked = "";
    /// Revoking is reversible (the program is asked again next time), so the confirmation uses the accent, not the destructive red.
    void RevokeGateway(string path) => AppWindow.Confirm(securityWindow, "撤銷授權？", "「" + TaskManagerView.VPNFileName(path) + "」之後要使用 USB 網路時，會再次詢問你是否允許。",
        "撤銷授權", () => { gatewayRevoked = path; GatewayRequest(new { action = "gateway-forget", path }); }, detail: path);

    Control GatewayPanel()
    {
        gatewayRows = new() { Spacing = 10 };
        gatewayState = Hint("正在讀取 USB 授權…", "Ink", Scale.Secondary);
        gatewayDeviceStatus = Label("USB 專線應用程式通訊授權", Scale.Section, FontWeight.SemiBold);
        gatewayMacPill = new StatusPill("Mac USB · 讀取中", Scale.Caption);
        gatewayIPadPill = new StatusPill("iPad USB · 讀取中", Scale.Caption);
        gatewayAllowSummaryPill = new StatusPill("允許 0", Scale.Caption);
        gatewayAllowSummaryPill.Set("Ok");
        gatewayBlockSummaryPill = new StatusPill("阻止 0", Scale.Caption);
        gatewayBlockSummaryPill.Set("Idle");

        if (latestUSBStatus != null) UpdateGatewayDevices(latestUSBStatus);

        var peerBar = new WrapPanel { ItemSpacing = 8, LineSpacing = 6 };
        peerBar.Children.Add(gatewayMacPill);
        peerBar.Children.Add(gatewayIPadPill);
        peerBar.Children.Add(gatewayAllowSummaryPill);
        peerBar.Children.Add(gatewayBlockSummaryPill);

        var headTop = Columns("Auto,*,Auto",
            IconTile.Solid(Icons.Usb, "TilePurple", 36),
            WithMargin(Column(3,
                gatewayDeviceStatus,
                Hint("SSH、SMB 與 Moonlight 使用現有 USB 直連及系統服務設定；此處管理其他本機執行檔透過 USB 專線通訊的獨立授權。")), new Thickness(12, 0, 12, 0)),
            gatewayState);
        foreach (var c in headTop.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var head = Card(Column(10, headTop, Rule(), peerBar), new Thickness(16, 12));
        head.Margin = new Thickness(0, 6, 0, 12);
        return Rows("Auto,*", head, new ScrollViewer { Content = gatewayRows, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled });
    }

    void UpdateGateway(JsonElement d)
    {
        var id = Text(d, "request_id");
        if (id != "" && (id != gatewayPendingID || Text(d, "action") != gatewayPendingAction) || id == "" && !preview && gatewayPendingID != "") return;
        if (id != "")
        {
            gatewayTimer?.Stop();
            gatewayPendingID = gatewayPendingAction = "";
            ShareRequest(new { action = "ui-result-ack", id, decision = "gateway" });
        }
        var problem = Text(d, "problem");
        var active = d.TryGetProperty("active_links", out var n) ? n.GetInt32() : 0;
        if (!d.TryGetProperty("grants", out _) && problem != "")
        {
            gatewayState.Text = Friendly.Explain("未完成：" + problem).Message;
            gatewayFooterText = "USB 授權尚未確認 · 可重新整理";
            if (securityTabs?.SelectedIndex == GatewayTab) securityCount.Text = gatewayFooterText;
            return;
        }
        gatewayState.Text = problem.Length > 0 ? Friendly.Explain("未完成：" + problem).Message
            : active > 0 ? "預設攔截未授權程式" : "未連接 USB 裝置 · 授權已保留";
        gatewayState.Res(TextBlock.ForegroundProperty, problem.Length > 0 ? "Warn" : active > 0 ? "Ok" : "Muted");
        gatewayState.FontWeight = FontWeight.SemiBold;

        CancelGatewaySignatures();
        gatewayRows.Children.Clear();
        gatewaySignatureCancellation = new CancellationTokenSource();
        var token = gatewaySignatureCancellation.Token;
        var generation = gatewaySignatureGeneration;

        var grants = Entries(d, "grants").ToArray();
        var allowCount = grants.Count(g => Text(g, "decision") == "allow");
        var blockCount = grants.Length - allowCount;
        gatewayAllowSummaryPill?.Set(allowCount > 0 ? "Ok" : "Idle", $"允許 {allowCount}");
        gatewayBlockSummaryPill?.Set(blockCount > 0 ? "Error" : "Idle", $"阻止 {blockCount}");

        foreach (var grant in grants)
        {
            var path = Text(grant, "path");
            var allow = Text(grant, "decision") == "allow";
            var signature = Hint(preview ? "數位簽章：需由 Windows 驗證（介面預覽）" : "數位簽章：正在驗證…");
            var sigBox = SubCard(Row(8, Icons.Make(Icons.Shield, 14, "Muted"), signature), new Thickness(10, 7));

            var decision = new StatusPill(allow ? "允許通訊" : "已阻止", Scale.Caption);
            decision.Set(allow ? "Ok" : "Error");

            var copyPath = IconButton(Icons.Copy, "複製程式路徑", () => Copy(path, "程式路徑"));
            copyPath.Width = copyPath.Height = 28;
            var trailing = Row(6, decision, copyPath, Action("撤銷授權", () => RevokeGateway(path), danger: true));

            var iconBadge = new Border
            {
                Width = 34, Height = 34, CornerRadius = new CornerRadius(9),
                Child = new ProgramIconView(path) { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
            }.Res(Border.BackgroundProperty, allow ? "OkSoft" : "ErrorSoft");

            var heading = Columns("Auto,*,Auto",
                iconBadge,
                WithMargin(Column(2, Label(TaskManagerView.VPNFileName(path), Scale.Body, FontWeight.SemiBold), Hint(path, "Muted", Scale.Caption)), new Thickness(12, 0)),
                trailing);
            foreach (var c in heading.Children) c.VerticalAlignment = VerticalAlignment.Center;

            gatewayRows.Children.Add(Card(Column(10, heading, sigBox), new Thickness(16, 12)));
            if (!preview && securityWindow != null) _ = CheckGrantSignature(signature, path, Text(grant, "sha256"), generation, token);
        }

        if (gatewayRows.Children.Count == 0)
            gatewayRows.Children.Add(EmptyState.Make(Icons.Shield, "尚無程式授權", "程式第一次要求使用 USB 網路時，會在這裡詢問你。"));

        gatewayFooterText = $"{grants.Length} 項 USB 授權（允許 {allowCount} · 阻止 {blockCount}） · {DateTime.Now:HH:mm:ss}";
        if (securityTabs?.SelectedIndex == GatewayTab) securityCount.Text = gatewayFooterText;
    }
}
