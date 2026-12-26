using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    readonly Queue<(JsonElement Data, DateTimeOffset Expires)> vpnRequests = new();
    readonly Dictionary<string, DateTimeOffset> vpnSeen = new(StringComparer.Ordinal);
    readonly HashSet<string> vpnDecisions = new(StringComparer.Ordinal);
    Window? vpnPrompt;
    string vpnPromptPath = "";
    Action<object>? vpnPreviewDecision;

    void ShowVPNRequest(JsonElement message)
    {
        if (!message.TryGetProperty("request", out var request) || request.ValueKind != JsonValueKind.Object ||
            !DateTimeOffset.TryParse(Text(request, "expires_at"), out var expires) || expires <= DateTimeOffset.UtcNow ||
            !Guid.TryParseExact(Text(request, "request_id"), "B", out _) || vpnRequests.Count >= 4) return;
        foreach (var id in vpnSeen.Keys.Where(id => vpnSeen[id] <= DateTimeOffset.UtcNow).ToArray()) vpnSeen.Remove(id);
        var path = Text(request, "path");
        if (string.Equals(vpnPromptPath, path, StringComparison.OrdinalIgnoreCase) ||
            vpnRequests.Any(x => string.Equals(Text(x.Data, "path"), path, StringComparison.OrdinalIgnoreCase))) return;
        if (!vpnSeen.TryAdd(Text(request, "request_id"), expires)) return;
        vpnRequests.Enqueue((request.Clone(), expires));
        NextVPNRequest();
    }

    void NextVPNRequest()
    {
        if (vpnPrompt != null) return;
        while (vpnRequests.TryPeek(out var pending) && pending.Expires <= DateTimeOffset.UtcNow)
            vpnRequests.Dequeue();
        if (!vpnRequests.TryDequeue(out var item)) return;

        var request = item.Data;
        var path = Text(request, "path");
        vpnPromptPath = path;
        var id = Text(request, "request_id");
        var signature = Hint("數位簽章：正在驗證…");
        var rememberChoice = new CheckBox { Content = "記住此程式的選擇" };
        var scope = Hint("");
        var cancel = new CancellationTokenSource();
        var token = cancel.Token;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(Math.Max(1, (item.Expires - DateTimeOffset.UtcNow).TotalMilliseconds)) };
        var answered = false;
        Window? dialog = null;
        void Reply(string decision, bool remember = false)
        {
            if (answered || item.Expires <= DateTimeOffset.UtcNow) return;
            answered = true;
            var requestID = Guid.NewGuid().ToString("N");
            var value = new { action = "vpn-decide", id, request_id = requestID, decision, remember };
            if (preview) vpnPreviewDecision?.Invoke(value);
            else {
                if (vpnDecisions.Count >= 128) vpnDecisions.Clear();
                vpnDecisions.Add(requestID);
                DesktopClient.Send(value);
            }
        }
        void Decide(string decision, bool remember = false)
        {
            Reply(decision, remember);
            dialog!.Close();
        }
        var deny = Action("暫時拒絕", () => Decide("deny", rememberChoice.IsChecked == true));
        var allow = Action("暫時允許", () => Decide(rememberChoice.IsChecked == true ? "always" : "once"), primary: true);
        void UpdateScope()
        {
            var shouldRemember = rememberChoice.IsChecked == true;
            ((TextBlock)deny.Content!).Text = shouldRemember ? "始終拒絕" : "暫時拒絕";
            ((TextBlock)allow.Content!).Text = shouldRemember ? "始終允許" : "暫時允許";
            scope.Text = shouldRemember
                ? "以後依這個選擇處理此程式。可在程式清單修改。"
                : "暫時拒絕後 60 秒內不再詢問。暫時允許到關閉 VPN 或修改 VPN 設定為止。";
        }
        rememberChoice.IsCheckedChanged += (_, _) => UpdateScope();
        UpdateScope();
        var buttons = Row(8, deny, allow);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        var name = Label(TaskManagerView.VPNFileName(path), Scale.Title, FontWeight.SemiBold);
        name.TextWrapping = TextWrapping.Wrap;
        var destination = Text(request, "remote") + " · " + Text(request, "protocol").ToUpperInvariant();
        var body = new List<Control> {
            Row(10, new ProgramIconView(path), name),
            Hint(path, "Ink"),
            Hint("欲連線到 " + destination),
            signature
        };
        if (string.Equals(TaskManagerView.VPNFileName(path), "svchost.exe", StringComparison.OrdinalIgnoreCase))
            body.Add(Hint("提示：svchost.exe 承載 Windows 系統設定、Windows 更新與網路狀態檢測（NCSI）；封鎖後系統設定將無法聯網。", "Warn"));
        body.Add(Rule());
        body.Add(rememberChoice);
        body.Add(scope);
        body.Add(buttons);
        dialog = vpnPrompt = AppWindow.Dialog("外網連線請求（經 USB 代理）", 530,
            Column(12, body.ToArray()), topmost: true);
        dialog.Closed += (_, _) => {
            timer.Stop();
            cancel.Cancel();
            cancel.Dispose();
            Reply("deny");
            vpnPrompt = null;
            vpnPromptPath = "";
            NextVPNRequest();
        };
        timer.Tick += (_, _) => dialog.Close();
        timer.Start();
        if (IsVisible) dialog.Show(this); else dialog.Show();
        if (preview) signature.Text = "數位簽章：未簽署（介面預覽）";
        else _ = Verify();

        async Task Verify()
        {
            try {
                var result = await Task.Run(() => ExecutableSignature.InspectAsync(path, Text(request, "sha256"), token), token);
                if (!token.IsCancellationRequested && vpnPrompt == dialog) ShowSignature(signature, result);
            } catch (OperationCanceledException) { }
        }
    }
}
