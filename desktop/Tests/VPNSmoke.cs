using System.Text.Json;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.VisualTree;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    void RunVPNSmoke()
    {
        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }
        static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        static void ToggleCheck(Control root, string name)
        {
            var box = root.GetVisualDescendants().OfType<CheckBox>().FirstOrDefault(c => c.IsEnabled && AutomationProperties.GetName(c) == name)
                ?? throw new InvalidOperationException($"VPN smoke checkbox missing ({name})");
            box.IsChecked = !(box.IsChecked == true);
            box.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }
        static Button ButtonNamed(Control root, string name) => root.GetVisualDescendants().OfType<Button>()
            .FirstOrDefault(b => AutomationProperties.GetName(b) == name || b.Content is TextBlock label && label.Text == name)
            ?? throw new InvalidOperationException($"VPN smoke button missing ({name})");

        const string running = @"C:\Programs\VPNGroup.exe";
        const string offline = @"C:\Programs\Offline.exe";
        var sample = new RunningProgram(55, 10, "VPNGroup", running, "", null, null, new("unsigned"));
        OpenSecurity(TasksTab);
        var applies = new List<JsonElement>();
        vpnPreviewApply = request => applies.Add(JsonSerializer.SerializeToElement(request));
        try {
            securityWindow!.UpdateLayout();
            Require(vpnSettingsDrawer is { IsVisible: true }, "proxy settings must always be expanded");
            Require(vpnApply is { IsVisible: false }, "save action must be hidden with no edits");
            var advanced = vpnSettingsDrawer!.GetVisualDescendants().OfType<Expander>().Single(e => Equals(e.Header, "進階設定"));
            Require(!advanced.IsExpanded, "advanced settings must start collapsed");
            advanced.IsExpanded = true;
            securityWindow.UpdateLayout();
            Require(ButtonNamed(advanced, "清除所有外網規則") == vpnReset, "clear action must be inside advanced settings");
            advanced.IsExpanded = false;
            Require(vpnUpstreamSelect?.SelectedIndex == 0 && vpnUpstreamSelect.ItemCount == 3 &&
                socksPortInput is { IsVisible: true, Text: "8889" } && vpnPasswordInput is { IsVisible: true, PasswordChar: '•' } &&
                !socksProbeButton.IsEnabled, "default SS needs a masked password before probing");
            socksPortInput!.Text = "9000";
            Click(ButtonNamed(securityWindow, "限制僅開放 USB（Mac 防火牆）"));
            var commands = macSSFirewallWindow ?? throw new InvalidOperationException("Mac firewall dialog did not open");
            commands.UpdateLayout();
            var snippets = commands.GetVisualDescendants().OfType<TextBox>().Select(b => b.Text ?? "").ToArray();
            Require(snippets.Length == 3 && snippets[0].Contains("${PORT:-9000}") &&
                snippets[0].Contains("10.6.9.1/32") && snippets[0].Contains("block drop in quick inet6") &&
                snippets[1].Contains("${PORT:-9000}") && snippets[2].Contains("pfctl -X"),
                "dialog must show the documented rules, current draft port, verification and teardown");
            ButtonNamed(commands, "複製開啟命令");
            ButtonNamed(commands, "複製驗證命令");
            ButtonNamed(commands, "複製還原命令");
            commands.Close();
            socksPortInput.Text = "8889";

            SetVPNRule(running, "vpn-allow");
            vpnToggle!.IsChecked = true;
            Require(applies.Count == 0 && vpnToggle.IsChecked == false, "empty SS credentials cannot enable the tunnel");
            vpnPasswordInput!.Text = "test-fixture";
            vpnToggle.IsChecked = true;
            var enable = applies.Single();
            Require(Text(enable, "action") == "vpn-apply" && Text(enable, "upstream_mode") == "ss" &&
                Text(enable, "password") == "test-fixture" && enable.GetProperty("port").GetInt32() == 8889 &&
                enable.GetProperty("enabled").GetBoolean() && enable.GetProperty("vpn_toggle").GetBoolean() &&
                enable.GetProperty("vpn_rules").GetArrayLength() == 0 && vpnDraft.Enabled && vpnDraft.Count == 1,
                "main switch must apply SS credentials immediately and retain rule drafts");
            Require(vpnDraft.HasPassword && string.IsNullOrEmpty(vpnPasswordInput.Text) &&
                vpnPasswordInput.Watermark == "已保存密碼（留空保持不變）" && socksProbeButton.IsEnabled,
                "saved password must be represented by presence only");
            Click(ButtonNamed(securityWindow, "顯示密碼"));
            Require(vpnPasswordInput.Text == "test-fixture" && vpnPasswordInput.PasswordChar == '\0' &&
                !VPNSettingsDirty && vpnApply is { IsVisible: true, Content: TextBlock { Text: "保存更改 (1)" } },
                "revealing saved password must not mark settings dirty");
            Click(ButtonNamed(securityWindow, "隱藏密碼"));
            Require(string.IsNullOrEmpty(vpnPasswordInput.Text) && vpnPasswordInput.PasswordChar == '•',
                "hiding unmodified revealed password must clear plain text");

            vpnUpstreamSelect!.SelectedIndex = 2;
            Require(socksPortInput.Text == "1096" && !vpnPasswordInput.IsVisible && socksProbeButton.IsEnabled,
                "iPad SOCKS5 must select the bridge port and require no password");
            vpnUpstreamSelect.SelectedIndex = 1;
            Require(socksPortInput.Text == "1080" && !vpnPasswordInput.IsVisible && socksProbeButton.IsEnabled,
                "SOCKS5 switches to its own default and requires no password");
            socksPortInput.Text = "445";
            Require(!socksProbeButton.IsEnabled, "reserved proxy ports must be rejected");
            vpnToggle.IsChecked = false;
            Require(applies.Count == 2 && !applies[1].GetProperty("enabled").GetBoolean() && vpnDraft.Count == 1,
                "turning off must work with invalid unsaved input and retain drafts");
            vpnToggle.IsChecked = true;
            Require(applies.Count == 2 && vpnToggle.IsChecked == false, "invalid port cannot enable the tunnel");
            socksPortInput.Text = "1080";
            vpnToggle.IsChecked = true;
            Require(applies.Count == 3 && Text(applies[2], "upstream_mode") == "socks5" &&
                applies[2].GetProperty("port").GetInt32() == 1080, "SOCKS5 enable must send its correct port");
            vpnUpstreamSelect.SelectedIndex = 0;
            Require(socksPortInput.Text == "8889" && socksProbeButton.IsEnabled && string.IsNullOrEmpty(vpnPasswordInput.Text),
                "switching back to SS can reuse the saved password");
            Click(vpnApply!);
            Require(applies.Count == 4 && Text(applies[3], "upstream_mode") == "ss" &&
                Text(applies[3], "password") == "" && vpnDraft.HasPassword, "blank password updates must retain saved credentials");
            Require(vpnApply!.Parent == vpnChanges!.Parent && vpnApply.VerticalAlignment == vpnChanges.VerticalAlignment,
                "save feedback must share the button's centered row");

            var saveID = new string('e', 32);
            vpnRequestID = saveID;
            vpnRequestAction = "vpn-apply";
            RefreshVPNControls();
            Require(vpnChanges.Text == "正在保存…", "a pending save must show immediate feedback");
            UpdateVPN(JsonSerializer.SerializeToElement(new {
                action = "vpn-apply", request_id = saveID, problem = "",
                status = new { enabled = true, upstream_mode = "ss", port = 8889, has_password = true,
                    state = "disconnected", rules = Array.Empty<VPNProgramRule>() }
            }));
            Require(vpnChanges.Text == "已保存" && !vpnApply.IsVisible && vpnStateCode == "disconnected" && vpnDraft.Upstream == "ss",
                "successful save must acknowledge the persisted SS settings even when the upstream is disconnected");
        } finally {
            vpnPreviewApply = null;
            ReceiveVPN(false, "ss", "8889", [], true);
        }
        var taskView = taskManager!;
        taskView.Programs = [sample, sample with { Pid = 56 }];
        taskView.Render();
        securityWindow!.UpdateLayout();
        ToggleCheck(taskView.View, "VPNGroup · 允許聯網");
        securityWindow.UpdateLayout();
        Click(ButtonNamed(taskView.View, "展開VPNGroup的進程"));
        Require(((RunningProgram[])taskView.List.ItemsSource!).Count(p => p.GroupChild && taskView.VPNMode(p.Path) == "vpn-allow") == 2,
            "expanded PIDs must share the executable's VPN permission");
        SetVPNRule(offline, "block");
        Require(((RunningProgram[])taskView.List.ItemsSource!)[^1] is { Offline: true } && taskView.VPNMode(offline) == "block",
            "rule for a closed executable must be available below the running list");
        securityWindow.UpdateLayout();
        ToggleCheck(taskView.View, "VPNGroup · 封鎖");
        Require(vpnDraft.Count == 2 && vpnDraft.Mode(running) == "block", "checkbox columns update one draft per executable");
        Require(vpnApply is { IsVisible: true, Content: TextBlock { Text: "保存更改 (2)" } }, "save action must count changed executable paths");
        Click(vpnApply!);
        Require(vpnDraft.Count == 0 && vpnDraft.Mode(running) == "block" && vpnDraft.Mode(offline) == "block", "batch apply must preserve both rules");
        Require(vpnApply is { IsVisible: false }, "save action must hide after saving");
        securityWindow.UpdateLayout();
        ToggleCheck(taskView.View, "VPNGroup · 封鎖");
        Require(vpnDraft.Count == 1 && vpnDraft.Mode(running) == "" && vpnDraft.Rules.Count() == 1, "unchecking an applied checkbox must stage removal");
        SetVPNRule(running, "block");
        Require(vpnDraft.Count == 0, "returning to saved permission must clear its draft");
        SetVPNRule(running, "vpn-allow");
        Click(vpnApply!);
        Click(ButtonNamed(taskView.View, "已封鎖"));
        Require(((RunningProgram[])taskView.List.ItemsSource!).Single().Path == offline, "blocked filter must also show offline rules");
        securityWindow.Close();

        var replies = new List<JsonElement>();
        vpnPreviewDecision = x => replies.Add(JsonSerializer.SerializeToElement(x));
        try {
            JsonElement Request(string id, string path) => JsonSerializer.SerializeToElement(new {
                request = new { request_id = id, path, protocol = "tcp", remote = "203.0.113.4:443",
                    expires_at = DateTimeOffset.UtcNow.AddMinutes(1) }
            });
            ShowVPNRequest(Request("{00000000-0000-0000-0000-000000000001}", running));
            var first = vpnPrompt!;
            var secondRequest = Request("{00000000-0000-0000-0000-000000000002}", offline);
            ShowVPNRequest(secondRequest);
            ShowVPNRequest(secondRequest);
            Require(vpnPrompt == first && vpnRequests.Count == 1, "VPN requests must queue and deduplicate");
            first.UpdateLayout();
            first.GetVisualDescendants().OfType<CheckBox>().Single().IsChecked = true;
            Click(ButtonNamed(first, "始終允許"));
            var second = vpnPrompt!;
            Require(second != first && vpnRequests.Count == 0 && Text(replies.Single(), "decision") == "always",
                "permanent decision must advance the queue exactly once");
            second.UpdateLayout();
            second.GetVisualDescendants().OfType<CheckBox>().Single().IsChecked = true;
            Click(ButtonNamed(second, "始終拒絕"));
            Require(vpnPrompt == null && replies.Count == 2 && Text(replies[1], "decision") == "deny" && replies[1].GetProperty("remember").GetBoolean(),
                "remembered deny must target the queued request");
            ShowVPNRequest(Request("{00000000-0000-0000-0000-000000000003}", running));
            vpnPrompt!.UpdateLayout();
            Click(ButtonNamed(vpnPrompt, "暫時允許"));
            Require(Text(replies[2], "decision") == "once" && !replies[2].GetProperty("remember").GetBoolean(),
                "session permission must not persist as a rule");

            ShowVPNRequest(Request("{00000000-0000-0000-0000-000000000004}", running));
            ShowVPNRequest(Request("{00000000-0000-0000-0000-000000000005}", running));
            ShowVPNRequest(Request("{00000000-0000-0000-0000-000000000006}", offline));
            Require(vpnPrompt != null && vpnRequests.Count == 1, "requests for the same executable must deduplicate across IDs");
            vpnPrompt!.UpdateLayout();
            Click(ButtonNamed(vpnPrompt, "暫時拒絕"));
            Require(vpnPrompt != null && vpnRequests.Count == 0 && Text(replies[3], "decision") == "deny" && !replies[3].GetProperty("remember").GetBoolean(),
                "temporary denial must preserve queued requests and avoid persisting a block");
            var queuedPrompt = vpnPrompt!;
            queuedPrompt.GetVisualDescendants().OfType<CheckBox>().Single().IsChecked = true;
            queuedPrompt.Close();
            Require(vpnPrompt == null && Text(replies[4], "decision") == "deny" && !replies[4].GetProperty("remember").GetBoolean(),
                "closing a request must deny it without persisting a block");
        } finally {
            vpnPreviewDecision = null;
            vpnPrompt?.Close();
            ReceiveVPN(false, "ss", "8889", [], true);
        }
        Console.WriteLine("VPN_UI_SMOKE_OK");
    }
}
