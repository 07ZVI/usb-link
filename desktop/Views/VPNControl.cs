using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Suhang.Desktop;

internal sealed record VPNProgramRule(string Path, string Mode, string Sha256);

internal sealed class VPNDraft
{
    readonly Dictionary<string, VPNProgramRule> applied = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, VPNProgramRule> changes = new(StringComparer.OrdinalIgnoreCase);

    internal bool Enabled { get; private set; }
    internal string Upstream { get; private set; } = "ss";
    internal string Port { get; private set; } = "8889";
    internal bool HasPassword { get; private set; }
    internal IEnumerable<VPNProgramRule> AppliedRules => applied.Values;
    internal IEnumerable<VPNProgramRule> Rules => applied.Values.Where(r => !changes.ContainsKey(r.Path)).Concat(changes.Values.Where(r => r.Mode.Length > 0));
    internal int Count => changes.Count;
    internal bool HasChange(string path) => changes.ContainsKey(path);
    internal string Mode(string path) => changes.GetValueOrDefault(path)?.Mode ?? applied.GetValueOrDefault(path)?.Mode ?? "";
    internal void Set(string path, string mode)
    {
        if ((applied.GetValueOrDefault(path)?.Mode ?? "") == mode) changes.Remove(path);
        else changes[path] = new(path, mode, "");
    }

    internal void Receive(bool enabled, string upstream, string port, IEnumerable<VPNProgramRule> rules, bool reset, bool hasPassword)
    {
        Enabled = enabled;
        Upstream = upstream;
        Port = port;
        HasPassword = hasPassword;
        applied.Clear();
        foreach (var rule in rules) applied[rule.Path] = rule;
        if (reset) changes.Clear();
        else foreach (var path in changes.Keys.ToArray())
            if ((applied.GetValueOrDefault(path)?.Mode ?? "") == changes[path].Mode) changes.Remove(path);
    }
}

public sealed partial class Dashboard
{
    readonly VPNDraft vpnDraft = new();
    readonly ToggleSwitch vpnQuickToggle = Switch();
    readonly TextBlock vpnQuickStatus = Label("未啟用", Scale.Caption, key: "Muted");
    ToggleSwitch? vpnToggle;
    TextBox? socksPortInput, vpnPasswordInput;
    ComboBox? vpnUpstreamSelect;
    Window? macSSFirewallWindow;
    Control? vpnSettingsDrawer;
    string vpnUpstream = "ss";
    bool vpnSwitchPending;
    Action<object>? vpnPreviewApply;
    StatusPill? vpnState;
    TextBlock? vpnChanges, vpnProblem;
    Button? vpnApply, vpnReset;
    TextBlock? vpnUpstreamAddress;
    DispatcherTimer? vpnTimer, vpnPasswordTimer;
    bool syncingVPN, vpnLoaded, vpnPasswordVisible, vpnShowingSavedPassword;
    string vpnRequestID = "", vpnRequestAction = "", vpnPasswordReadID = "";
    string vpnStateCode = "off";
    string vpnSaveFeedback = "";
    bool VPNWritePending => vpnRequestID.Length > 0 && vpnRequestAction != "vpn-refresh";

    Control VPNControlBar()
    {
        vpnToggle = Switch();
        vpnToggle.IsChecked = vpnDraft.Enabled;
        Avalonia.Automation.AutomationProperties.SetName(vpnToggle, "經 USB 代理 聯網（USB 外網）");
        vpnState = new StatusPill("未啟用", Scale.Caption);
        vpnChanges = Hint("");
        vpnProblem = Hint("", "Warn");
        vpnProblem.IsVisible = false;
        vpnApply = Action("保存更改", ApplyVPNDraft, primary: true);
        vpnReset = Action("清除所有外網規則", () => AppWindow.Confirm(securityWindow, "清除所有外網規則？",
            "將關閉 Windows 的 USB Link VPN，清除已保存的程式外網規則與未保存的更改。", "清除所有外網規則", () => {
                if (preview) { ReceiveVPN(false, vpnDraft.Upstream, vpnDraft.Port, [], true, hasPassword: vpnDraft.HasPassword); return; }
                RequestVPN("vpn-clear");
            }));
        vpnToggle.IsCheckedChanged += (_, _) => ToggleVPN();

        vpnUpstreamSelect = new ComboBox {
            ItemsSource = new[] { "Mac · 圈 X SS", "Mac · SOCKS5", "iPad · SOCKS5" },
            SelectedIndex = VPNModeIndex(vpnUpstream)
        };
        Avalonia.Automation.AutomationProperties.SetName(vpnUpstreamSelect, "外網上游模式");
        vpnUpstreamSelect.SelectionChanged += (_, _) => {
            if (syncingVPN) return;
            var previousMode = vpnUpstream;
            var previousDefault = DefaultVPNPort(vpnUpstream);
            vpnUpstream = vpnUpstreamSelect.SelectedIndex switch { 1 => "socks5", 2 => "ipad-socks5", _ => "ss" };
            if (previousMode != vpnUpstream && (previousMode == "ipad-socks5" || vpnUpstream == "ipad-socks5" || socksPort.Length == 0 || socksPort == previousDefault)) {
                socksPort = vpnUpstream == vpnDraft.Upstream ? vpnDraft.Port : DefaultVPNPort(vpnUpstream);
                if (socksPortInput != null) socksPortInput.Text = socksPort;
            }
            ShowSOCKSProbeStatus("");
            RefreshVPNControls();
        };
        vpnUpstreamAddress = Label("", Scale.Caption, FontWeight.SemiBold, "Muted");
        vpnUpstreamAddress.FontFamily = new FontFamily(Palette.MonoStack);
        var ipBadge = new Border {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(8, 2), BorderThickness = new Thickness(1),
            Child = vpnUpstreamAddress, VerticalAlignment = VerticalAlignment.Center
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");

        var fields = CreateSOCKSProbeFields();
        var topLeft = new WrapPanel { ItemSpacing = 10, LineSpacing = 6, VerticalAlignment = VerticalAlignment.Center };
        topLeft.Children.Add(Row(8, IconTile.Solid(Icons.Globe, "TileBlue", 26), Label("USB 外網代理", Scale.Body, FontWeight.SemiBold), vpnUpstreamSelect, ipBadge));
        topLeft.Children.Add(Row(6, Label("連接埠", Scale.Secondary, key: "Muted"), fields[0], fields[1]));
        var topRight = Row(8, Label("接管外網", Scale.Secondary, FontWeight.SemiBold), vpnToggle, vpnState);
        topRight.VerticalAlignment = VerticalAlignment.Center;
        var topLine = Columns("*,Auto", topLeft, topRight);
        topLine.ColumnSpacing = 12;

        var secondLeft = new WrapPanel { ItemSpacing = 8, LineSpacing = 6, VerticalAlignment = VerticalAlignment.Center };
        foreach (var field in fields.Skip(2)) { field.VerticalAlignment = VerticalAlignment.Center; secondLeft.Children.Add(field); }
        var advExpander = new Expander
        {
            Header = "進階設定",
            Padding = new Thickness(6, 0),
            MinHeight = 28,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Right,
            Content = WithMargin(Row(8, vpnReset), new Thickness(0, 6, 0, 2))
        };
        var secondLine = Columns("*,Auto", secondLeft, advExpander);
        secondLine.ColumnSpacing = 12;

        vpnSettingsDrawer = Card(Column(5, topLine, secondLine, socksProbeStatusBanner, vpnProblem), new Thickness(12, 7));
        vpnSettingsDrawer.Margin = new Thickness(0, 2, 0, 6);
        RefreshVPNControls();
        return vpnSettingsDrawer;
    }

    Control VPNProgramActions() => Row(6, Action("新增程式…", PickVPNProgram, Icons.Plus), vpnApply!, vpnChanges!);

    void RefreshVPNControls()
    {
        SyncVPNQuick();
        if (syncingVPN || vpnToggle == null || vpnApply == null) return;
        var count = vpnDraft.Count + (VPNSettingsDirty ? 1 : 0);
        var busy = VPNWritePending;
        var editable = !busy && socksProbeID.Length == 0 && (preview || vpnLoaded);
        vpnToggle.IsEnabled = editable;
        vpnUpstreamSelect!.IsEnabled = editable;
        vpnUpstreamAddress!.Text = vpnUpstream == "ipad-socks5" ? "10.6.9.3" : "10.6.9.2";
        RefreshVPNProbeControls(editable);
        vpnReset!.IsEnabled = editable && (count > 0 || vpnDraft.Rules.Any() || vpnDraft.Enabled);
        vpnApply.IsVisible = count > 0;
        vpnApply.IsEnabled = editable && count > 0;
        ((TextBlock)vpnApply.Content!).Text = count > 0 ? $"保存更改 ({count})" : "保存更改";
        if (count > 0 && vpnSaveFeedback == "已保存") vpnSaveFeedback = "";
        vpnChanges!.Text = busy ? vpnRequestAction == "vpn-apply" && !vpnSwitchPending ? "正在保存…" : "正在處理…" : vpnSaveFeedback;
        vpnChanges.IsVisible = !string.IsNullOrEmpty(vpnChanges.Text);
        if (vpnProblem != null) vpnProblem.IsVisible = !string.IsNullOrEmpty(vpnProblem.Text);
        taskManager?.SetVPNEditable(editable);
        vpnState!.Set(vpnStateCode switch { "ready" => "Ok", "disconnected" => "Warn", "error" => "Error", _ => "Idle" }, vpnStateCode switch {
            "ready" => "隧道就緒",
            "disconnected" => "上游中斷 · 已攔截外網",
            "error" => "錯誤",
            _ => "未啟用"
        });
    }

    async void PickVPNProgram()
    {
        if (securityWindow == null || vpnRequestID.Length != 0 || !preview && !vpnLoaded) return;
        var owner = securityWindow;
        var picked = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions {
            Title = "選擇 Windows 程式", AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("Windows 程式") { Patterns = ["*.exe"] }]
        });
        if (owner != securityWindow) return;
        var path = picked.FirstOrDefault()?.TryGetLocalPath();
        if (path == null || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
        SetVPNRule(path, vpnDraft.Mode(path) is { Length: > 0 } existing ? existing : "vpn-allow");
    }

    void SetVPNRule(string path, string mode)
    {
        if (TaskManagerView.VPNLocked(path) || vpnRequestID.Length != 0 || !preview && !vpnLoaded) return;
        var owner = securityWindow;
        void Save()
        {
            if (owner != securityWindow || vpnRequestID.Length != 0) return;
            vpnDraft.Set(path, mode);
            taskManager?.Render(refreshPermissions: true);
            RefreshVPNControls();
        }
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length > 0 && path.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            AppWindow.Confirm(owner, "變更 Windows 程式的外網權限？",
                "這個程式位於 Windows 系統目錄。變更外網權限可能影響系統服務。", "確認變更", Save,
                cancel: () => { taskManager?.Render(refreshPermissions: true); RefreshVPNControls(); }, detail: path);
        else Save();
    }

    static int VPNModeIndex(string mode) => mode switch { "socks5" => 1, "ipad-socks5" => 2, _ => 0 };
    static string VPNModeLabel(string mode) => mode switch { "socks5" => "Mac SOCKS5", "ipad-socks5" => "iPad SOCKS5", _ => "Mac SS" };
    static string DefaultVPNPort(string mode) => mode switch { "socks5" => "1080", "ipad-socks5" => "1096", _ => "8889" };
    string DraftVPNPassword => vpnUpstream == "ss" && !vpnShowingSavedPassword ? vpnPasswordInput?.Text ?? "" : "";
    bool HasVPNCredential => vpnUpstream != "ss" || vpnDraft.HasPassword || DraftVPNPassword.Length != 0;
    bool VPNSettingsDirty => vpnUpstream != vpnDraft.Upstream || socksPort != vpnDraft.Port || DraftVPNPassword.Length != 0;
    bool TryVPNPort(out ushort port) => ValidVPNPort(socksPort, out port);

    void ToggleVPNPasswordVisibility()
    {
        if (vpnPasswordInput == null || vpnPasswordReadID.Length > 0) return;
        if (vpnPasswordVisible) {
            HideVPNPassword();
            RefreshVPNControls();
            return;
        }
        vpnPasswordVisible = true;
        vpnPasswordInput.PasswordChar = '\0';
        if (string.IsNullOrEmpty(vpnPasswordInput.Text) && vpnDraft.HasPassword) {
            if (preview) {
                syncingVPN = true;
                vpnPasswordInput.Text = "test-fixture";
                syncingVPN = false;
                vpnShowingSavedPassword = true;
            } else {
                vpnPasswordReadID = Guid.NewGuid().ToString("N");
                ShowSOCKSProbeStatus("正在讀取已保存的 SS 密碼…");
                vpnPasswordTimer?.Stop();
                vpnPasswordTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
                var pending = vpnPasswordReadID;
                vpnPasswordTimer.Tick += (_, _) => {
                    if (vpnPasswordReadID != pending) return;
                    vpnPasswordTimer?.Stop();
                    vpnPasswordReadID = "";
                    HideVPNPassword();
                    ShowSOCKSProbeStatus("讀取已保存的 SS 密碼逾時。");
                    RefreshVPNControls();
                };
                vpnPasswordTimer.Start();
                DesktopClient.Send(new { action = "vpn-password-read", request_id = vpnPasswordReadID });
            }
        }
        RefreshVPNControls();
    }

    void HideVPNPassword()
    {
        vpnPasswordTimer?.Stop();
        vpnPasswordReadID = "";
        vpnPasswordVisible = false;
        if (vpnPasswordInput != null) {
            vpnPasswordInput.PasswordChar = '•';
            if (vpnShowingSavedPassword) {
                syncingVPN = true;
                vpnPasswordInput.Text = "";
                syncingVPN = false;
            }
        }
        vpnShowingSavedPassword = false;
    }

    void SetVPNToggle(bool enabled)
    {
        syncingVPN = true;
        if (vpnToggle != null) vpnToggle.IsChecked = enabled;
        syncingVPN = false;
        SyncVPNQuick();
    }

    void SyncVPNQuick()
    {
        var previous = syncingVPN;
        syncingVPN = true;
        vpnQuickToggle.IsChecked = vpnDraft.Enabled;
        syncingVPN = previous;
        vpnQuickToggle.IsEnabled = !VPNWritePending && socksProbeID.Length == 0 && (preview || vpnLoaded);
        vpnQuickStatus.Text = !vpnLoaded && vpnRequestAction == "vpn-refresh" ? "讀取中…"
            : vpnStateCode switch {
                "ready" => "隧道就緒 · " + VPNModeLabel(vpnDraft.Upstream) + " :" + vpnDraft.Port,
                "disconnected" => "上游中斷 · 維持管制",
                "error" => "錯誤",
                _ => "未啟用"
            };
        vpnQuickStatus.Res(TextBlock.ForegroundProperty, vpnStateCode switch { "ready" => "Ok", "disconnected" => "Warn", "error" => "Error", _ => "Muted" });
    }

    void ToggleVPNQuick()
    {
        if (syncingVPN) return;
        var enabled = vpnQuickToggle.IsChecked == true;
        if (enabled == vpnDraft.Enabled) return;
        var portValid = TryVPNPort(out var port);
        if (enabled && (!portValid || !HasVPNCredential)) {
            SyncVPNQuick();
            OpenSecurity(TasksTab);
            if (vpnProblem != null)
                vpnProblem.Text = Friendly.Explain(portValid ? "VPN_SS_PASSWORD_REQUIRED" : "VPN_PROXY_PORT_INVALID").Message;
            RefreshVPNControls();
            return;
        }
        RequestVPN("vpn-apply", enabled, enabled ? vpnUpstream : "", enabled ? port : (ushort)0, toggle: true,
            password: enabled ? DraftVPNPassword : "");
    }

    void ToggleVPN()
    {
        if (syncingVPN || vpnToggle == null) return;
        var enabled = vpnToggle.IsChecked == true;
        if (enabled == vpnDraft.Enabled) return;
        ushort port = 0;
        var validPort = !enabled || TryVPNPort(out port);
        if (enabled && (!validPort || !HasVPNCredential)) {
            SetVPNToggle(false);
            if (vpnProblem != null) vpnProblem.Text = Friendly.Explain(validPort ? "VPN_SS_PASSWORD_REQUIRED" : "VPN_PROXY_PORT_INVALID").Message;
            RefreshVPNControls();
            return;
        }
        RequestVPN("vpn-apply", enabled, enabled ? vpnUpstream : "", port, toggle: true,
            password: enabled ? DraftVPNPassword : "");
    }

    void ApplyVPNDraft()
    {
        if (vpnApply?.IsEnabled != true) return;
        if (!VPNSettingsDirty) {
            RequestVPN("vpn-apply", vpnDraft.Enabled);
        } else if (TryVPNPort(out var port) && HasVPNCredential) {
            RequestVPN("vpn-apply", vpnDraft.Enabled, vpnUpstream, port, password: DraftVPNPassword);
        } else if (vpnProblem != null) {
            vpnSaveFeedback = "保存失敗";
            vpnProblem.Text = Friendly.Explain(TryVPNPort(out _) ? "VPN_SS_PASSWORD_REQUIRED" : "VPN_PROXY_PORT_INVALID").Message;
            RefreshVPNControls();
        }
    }

    void RequestVPN(string action, bool enabled = false, string upstream = "", ushort port = 0, bool toggle = false, string password = "")
    {
        if (VPNWritePending || action == "vpn-refresh" && vpnRequestID.Length > 0) return;
        var id = Guid.NewGuid().ToString("N");
        var rules = toggle ? Array.Empty<VPNProgramRule>() : vpnDraft.Rules.ToArray();
        object request = action == "vpn-apply"
            ? new { action, request_id = id, enabled, upstream_mode = upstream, port, password, vpn_toggle = toggle,
                vpn_rules = rules.Select(r => new { path = r.Path, mode = r.Mode, sha256 = r.Sha256 }).ToArray() }
            : new { action, request_id = id };
        if (preview) {
            if (action == "vpn-apply") {
                vpnPreviewApply?.Invoke(request);
                if (toggle && !enabled)
                    ReceiveVPN(false, vpnDraft.Upstream, vpnDraft.Port, vpnDraft.AppliedRules.ToArray(), false,
                        hasPassword: vpnDraft.HasPassword);
                else
                    ReceiveVPN(enabled, upstream.Length == 0 ? vpnDraft.Upstream : upstream, port == 0 ? vpnDraft.Port : port.ToString(),
                        toggle ? vpnDraft.AppliedRules.ToArray() : rules, !toggle, syncSettings: true,
                        hasPassword: vpnDraft.HasPassword || password.Length > 0);
            }
            return;
        }
        vpnRequestID = id;
        vpnRequestAction = action;
        vpnSwitchPending = toggle;
        if (action != "vpn-refresh") vpnSaveFeedback = "";
        if (vpnProblem != null) vpnProblem.Text = "";
        vpnTimer?.Stop();
        vpnTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(32) };
        vpnTimer.Tick += (_, _) => {
            if (vpnRequestID != id) return;
            vpnTimer?.Stop();
            if (action == "vpn-apply" && !toggle) vpnSaveFeedback = "保存未確認";
            vpnRequestID = vpnRequestAction = "";
            if (vpnSwitchPending) SetVPNToggle(vpnDraft.Enabled);
            vpnSwitchPending = false;
            if (vpnProblem != null) vpnProblem.Text = "等待外網權限回覆逾時，請重新整理核對。";
            RefreshVPNControls();
        };
        vpnTimer.Start();
        RefreshVPNControls();
        DesktopClient.Send(request);
    }

    void ReceiveVPN(bool enabled, string upstream, string port, VPNProgramRule[] rules, bool reset, bool syncSettings = false, bool hasPassword = false)
    {
        var settingsDirty = VPNSettingsDirty;
        vpnDraft.Receive(enabled, upstream, port, rules, reset, hasPassword);
        syncingVPN = true;
        if (reset || syncSettings || !settingsDirty) {
            vpnUpstream = upstream;
            socksPort = port;
            if (vpnUpstreamSelect != null) vpnUpstreamSelect.SelectedIndex = VPNModeIndex(upstream);
            if (socksPortInput != null) socksPortInput.Text = port;
            HideVPNPassword();
            if (vpnPasswordInput != null) vpnPasswordInput.Text = "";
        }
        if (vpnToggle != null) vpnToggle.IsChecked = enabled;
        syncingVPN = false;
        vpnLoaded = true;
        taskManager?.Render(refreshPermissions: true);
        RefreshVPNControls();
    }

    void UpdateVPN(JsonElement message)
    {
        var action = Text(message, "action");
        if (action == "vpn-probe") { UpdateSOCKSProbe(message); return; }
        var id = Text(message, "request_id");
        if (action == "vpn-password-read") {
            if (securityWindow == null || id.Length == 0 || id != vpnPasswordReadID) return;
            ShareRequest(new { action = "ui-result-ack", id, decision = "vpn" });
            vpnPasswordTimer?.Stop();
            vpnPasswordReadID = "";
            var readProblem = Text(message, "problem");
            if (readProblem.Length > 0) {
                HideVPNPassword();
                ShowSOCKSProbeStatus(Friendly.Explain(readProblem).Message);
            } else {
                var savedPassword = Text(message, "password");
                if (vpnPasswordInput != null && string.IsNullOrEmpty(vpnPasswordInput.Text) && savedPassword.Length > 0) {
                    syncingVPN = true;
                    vpnPasswordInput.Text = savedPassword;
                    syncingVPN = false;
                    vpnShowingSavedPassword = true;
                }
                ShowSOCKSProbeStatus("");
            }
            RefreshVPNControls();
            return;
        }
        var decision = action == "vpn-decide" && vpnDecisions.Remove(id);
        var correlated = id.Length != 0 && id == vpnRequestID && action == vpnRequestAction;
        if (action.Length != 0 && !correlated && !decision) return;
        if (correlated || decision) ShareRequest(new { action = "ui-result-ack", id, decision = "vpn" });
        var problem = Text(message, "problem");
        var requestSucceeded = correlated && problem.Length == 0;
        if (decision && problem.Length != 0 && securityWindow == null) {
            var error = AppWindow.Dialog("外網權限更新失敗", 430, Column(8, Hint(Friendly.Explain(problem).Message)));
            if (IsVisible) error.Show(this); else error.Show();
        }
        if (message.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.Object) {
            vpnStateCode = Text(status, "state");
            if (problem.Length == 0) problem = Text(status, "problem");
            var stateOnly = action.Length == 0 && vpnRequestID.Length == 0;
            if ((correlated || decision || stateOnly) && (vpnLoaded || problem.Length == 0) && status.TryGetProperty("enabled", out var active)) {
                var rules = status.TryGetProperty("rules", out var items) && items.ValueKind == JsonValueKind.Array
                    ? items.EnumerateArray().Select(r => new VPNProgramRule(Text(r, "path"), Text(r, "mode"), Text(r, "sha256"))).ToArray() : [];
                var upstream = Text(status, "upstream_mode") switch { "ipad-socks5" => "ipad-socks5", "socks5" => "socks5", _ => "ss" };
                var port = status.TryGetProperty("port", out var value) && value.TryGetUInt16(out var number) && number > 0
                    ? number.ToString() : DefaultVPNPort(upstream);
                var hasPassword = status.TryGetProperty("has_password", out var saved) && saved.ValueKind == JsonValueKind.True;
                var enabled = active.ValueKind == JsonValueKind.True;
                ReceiveVPN(enabled, upstream, port, rules,
                    requestSucceeded && !vpnSwitchPending && action != "vpn-refresh",
                    syncSettings: requestSucceeded && vpnSwitchPending && enabled, hasPassword: hasPassword);
            }
        }
        if (correlated) {
            vpnTimer?.Stop();
            if (action == "vpn-apply" && !vpnSwitchPending)
                vpnSaveFeedback = requestSucceeded ? "已保存" : "保存失敗";
            vpnRequestID = vpnRequestAction = "";
            if (vpnSwitchPending) SetVPNToggle(vpnDraft.Enabled);
            vpnSwitchPending = false;
        }
        if (vpnProblem != null && (problem.Length > 0 || correlated || decision))
            vpnProblem.Text = problem.Length == 0 ? "" : Friendly.Explain(problem).Message;
        SyncVPNQuick();
        RefreshVPNControls();
    }

    void CloseVPNPanel()
    {
        vpnTimer?.Stop();
        vpnPasswordTimer?.Stop();
        socksProbeTimer?.Stop();
        socksProbeID = "";
        vpnPasswordReadID = "";
        vpnPasswordVisible = false;
        vpnShowingSavedPassword = false;
        macSSFirewallWindow?.Close();
        vpnRequestID = vpnRequestAction = "";
        vpnSwitchPending = false;
        vpnSaveFeedback = "";
        vpnUpstreamSelect = null;
        vpnSettingsDrawer = null;
        vpnUpstreamAddress = null;
        vpnToggle = null;
        vpnPasswordRevealButton = null!;
        socksPortInput = null;
        if (vpnPasswordInput != null) {
            syncingVPN = true;
            vpnPasswordInput.Text = "";
            syncingVPN = false;
            vpnPasswordInput = null;
        }
        vpnProblem = null;
    }
}
