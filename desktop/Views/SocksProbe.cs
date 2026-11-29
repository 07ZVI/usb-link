using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    string socksPort = "8889", socksProbeID = "", vpnProbeMode = "";
    TextBlock socksProbeStatus = null!;
    Border socksProbeStatusBanner = null!;
    Button socksProbeButton = null!, macSSFirewallButton = null!, vpnPasswordRevealButton = null!;
    DispatcherTimer? socksProbeTimer;

    static bool ValidVPNPort(string text, out ushort port) =>
        ushort.TryParse(text, out port) && port is not (0 or 22 or 445 or 10690 or (>= 47984 and <= 47990) or (>= 47998 and <= 48010));

    Control[] CreateSOCKSProbeFields()
    {
        var port = socksPortInput = new TextBox { Text = socksPort, Watermark = "連接埠", Width = 76, Height = Scale.ControlHeight, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center, MaxLength = 5 };
        Avalonia.Automation.AutomationProperties.SetName(port, "USB 代理連接埠");
        var password = vpnPasswordInput = new TextBox { PasswordChar = '•', Width = 216, Height = Scale.ControlHeight, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center };
        Avalonia.Automation.AutomationProperties.SetName(password, "圈 X SS 密碼");
        password.TextChanged += (_, _) => {
            if (syncingVPN) return;
            vpnShowingSavedPassword = false;
            ShowSOCKSProbeStatus("");
            RefreshVPNControls();
        };
        vpnPasswordRevealButton = Action("顯示密碼", ToggleVPNPasswordVisibility);
        socksProbeStatus = Hint("", "Ink", Scale.Caption);
        socksProbeStatusBanner = new Border
        {
            CornerRadius = new CornerRadius(Scale.ControlRadius),
            Padding = new Thickness(10, 5),
            IsVisible = false,
            Child = Row(6, Icons.Make(Icons.Info, 13, "Accent"), socksProbeStatus)
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        socksProbeStatusBanner.BorderThickness = new Thickness(1);
        macSSFirewallButton = Action("限制僅開放 USB（Mac 防火牆）", ShowMacSSFirewall);
        socksProbeButton = Action("測試連通", () => {
            if (!TryVPNPort(out var value) || !HasVPNCredential || socksProbeID.Length > 0) return;
            if (preview) { ShowSOCKSProbeStatus("預覽模式"); return; }
            socksProbeID = Guid.NewGuid().ToString("N");
            vpnProbeMode = vpnUpstream;
            ShowSOCKSProbeStatus(vpnProbeMode == "ss" ? "正在測試圈 X SS 認證與 DNS…" : "正在測試 SOCKS5 握手…");
            socksProbeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
            socksProbeTimer.Tick += (_, _) => CompleteSOCKSProbe("等候連通測試結果逾時。");
            socksProbeTimer.Start();
            RefreshVPNControls();
            DesktopClient.Send(new { action = "vpn-probe", request_id = socksProbeID, upstream_mode = vpnProbeMode, port = value, password = DraftVPNPassword });
        });
        port.PropertyChanged += (sender, change) => {
            if (syncingVPN || change.Property != TextBox.TextProperty) return;
            socksPort = (port.Text ?? "").Trim();
            ShowSOCKSProbeStatus(socksPort.Length == 0 || ValidVPNPort(socksPort, out _)
                ? "" : Friendly.Explain("VPN_PROXY_PORT_INVALID").Message);
            RefreshVPNControls();
        };
        return [port, socksProbeButton, password, vpnPasswordRevealButton, macSSFirewallButton];
    }

    void RefreshVPNProbeControls(bool editable)
    {
        socksPortInput!.IsEnabled = editable;
        var ss = vpnUpstream == "ss";
        vpnPasswordInput!.IsVisible = ss;
        vpnPasswordInput.IsEnabled = editable;
        vpnPasswordInput.PasswordChar = vpnPasswordVisible ? '\0' : '•';
        vpnPasswordInput.Watermark = vpnDraft.HasPassword ? "已保存密碼（留空保持不變）" : "輸入圈 X SS 密碼";
        vpnPasswordRevealButton.IsVisible = ss;
        vpnPasswordRevealButton.IsEnabled = editable && vpnPasswordReadID.Length == 0 &&
            (vpnPasswordVisible || vpnDraft.HasPassword || !string.IsNullOrEmpty(vpnPasswordInput.Text));
        if (vpnPasswordRevealButton.Content is TextBlock label)
            label.Text = vpnPasswordVisible ? "隱藏密碼" : "顯示密碼";
        macSSFirewallButton.IsVisible = ss;
        macSSFirewallButton.IsEnabled = TryVPNPort(out _);
        socksProbeButton.IsEnabled = editable && TryVPNPort(out _) && HasVPNCredential;
    }

    void UpdateSOCKSProbe(JsonElement response)
    {
        var id = Text(response, "request_id");
        if (securityWindow == null || id.Length == 0 || id != socksProbeID || Text(response, "action") != "vpn-probe") return;
        ShareRequest(new { action = "ui-result-ack", id, decision = "vpn" });
        var problem = Text(response, "problem");
        CompleteSOCKSProbe(problem.Length > 0 ? Friendly.Explain(problem).Message
            : vpnProbeMode == "ss" ? "Mac USB 的圈 X SS 認證成功，DNS 已透過 SS 回覆。"
            : "USB 代理的 SOCKS5 握手成功。外網節點尚未測試。");
    }

    void ShowSOCKSProbeStatus(string message)
    {
        socksProbeStatus.Text = message;
        var visible = message.Length > 0;
        socksProbeStatus.IsVisible = visible;
        if (socksProbeStatusBanner != null)
        {
            socksProbeStatusBanner.IsVisible = visible;
            var isOk = message.Contains("成功", StringComparison.Ordinal);
            var isWarn = message.Contains("失敗", StringComparison.Ordinal) || message.Contains("逾時", StringComparison.Ordinal) || message.Contains("無法", StringComparison.Ordinal) || message.Contains("避開", StringComparison.Ordinal);
            socksProbeStatusBanner.Res(Border.BackgroundProperty, isOk ? "OkSoft" : isWarn ? "WarnSoft" : "Field");
            socksProbeStatus.Res(TextBlock.ForegroundProperty, isOk ? "Ok" : isWarn ? "Warn" : "Ink");
        }
    }

    void CompleteSOCKSProbe(string message)
    {
        socksProbeTimer?.Stop();
        socksProbeID = "";
        ShowSOCKSProbeStatus(message);
        RefreshVPNControls();
    }

    void ShowMacSSFirewall()
    {
        if (securityWindow is not { } page || macSSFirewallWindow != null || !TryVPNPort(out var port)) return;
        using var stream = typeof(Dashboard).Assembly.GetManifestResourceStream("MacSSFirewall")
            ?? throw new InvalidOperationException("Mac SS firewall resource missing");
        using var reader = new StreamReader(stream);
        var snippets = reader.ReadToEnd().ReplaceLineEndings("\n").Split("```", StringSplitOptions.None)
            .Where(s => s.StartsWith("sh\n", StringComparison.Ordinal))
            .Select(s => s[3..].Trim().Replace("${PORT:-8889}", $"${{PORT:-{port}}}", StringComparison.Ordinal)).ToArray();

        var status = Hint("");
        var dialog = macSSFirewallWindow = AppWindow.Dialog("限制僅開放 USB（Mac 防火牆）", 720,
            Column(10, Hint($"先在 Mac 關閉圈 X SS 並連上 USB Link。貼上開啟命令後，再啟動連接埠 {port} 的 SS 伺服器。"),
                CommandBox("開啟", snippets[0]), CommandBox("驗證", snippets[1]), CommandBox("還原", snippets[2]), status));
        dialog.Closed += (_, _) => macSSFirewallWindow = null;
        _ = dialog.ShowDialog(page.Owner);

        Control CommandBox(string name, string command)
        {
            var code = new TextBox { Text = command, IsReadOnly = true, AcceptsReturn = true,
                TextWrapping = Avalonia.Media.TextWrapping.NoWrap, FontFamily = new Avalonia.Media.FontFamily("monospace"), Height = 130 };
            return Column(4, Row(8, Label(name, Scale.Secondary),
                Action($"複製{name}命令", async () => {
                    if (TopLevel.GetTopLevel(code)?.Clipboard is not { } clipboard) return;
                    try {
                        await clipboard.SetTextAsync(command + "\n");
                        status.Text = $"已複製{name}命令。";
                    } catch (Exception) {
                        status.Text = "無法寫入剪貼簿，請從命令欄選取並複製。";
                    }
                })), code);
        }
    }
}
