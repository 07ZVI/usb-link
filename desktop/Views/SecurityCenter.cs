using System.Text.Json;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    void RunSecuritySmoke()
    {
        // Preview-only regression: closing and reopening must release logical
        // parents, and scoped editor windows must attach to the current owner.
        try {
            if (new[] { "", "0", "445", "10690", "65536", "abc" }.Any(value => ValidVPNPort(value, out _)) ||
                !ValidVPNPort("1080", out var port) || port != 1080)
                throw new InvalidOperationException("Proxy port field must reject invalid and reserved ports");
            if (smbAccountName != null || smbPassword != null || smbNewPassword != null || smbAccountProblem != null || smbGuest != null)
                throw new InvalidOperationException("account controls constructed before opening");
            if (!ReferenceEquals(Icons.SharedGeometry(Icons.Shield), Icons.SharedGeometry(Icons.Shield)))
                throw new InvalidOperationException("repeated icon geometry parsed twice");
            for (var i = 0; i < 3; i++) {
                OpenSMBManager();
                using var account = JsonDocument.Parse("""{"account":{"exists":true,"username":"USBLinkShare","local_name":"USBLinkShare"},"guest":false,"problem":""}""");
                UpdateSMBAccount(account.RootElement);
                if (smbAccountName!.Text != "USBLinkShare")
                    throw new InvalidOperationException("lazy account window state rendering");
                smbAccountWindow!.Close();
                if (smbAccountWindow != null) throw new InvalidOperationException("account close lifecycle");
            }
            RunSMBAccountSmoke();
            RunOpenSSHSmoke();
            RunVPNSmoke();
            for (var i = 0; i < 3; i++) {
                SeedSecurityPreview();
                if (renderedSecurityTabs.Count != 0 || connectionRows.Children.Count != 1)
                    throw new InvalidOperationException("hidden security lists populated before selection");
                securityTabs!.SelectedIndex = FirewallTab; RenderSecurityTab();
                securityTabs.SelectedIndex = DiagnosticsTab; RenderSecurityTab();
                if (firewallRows.Children.Count != 2 || connectionRows.Children.Count != 1 || usbRows.Children.Count != 11) throw new InvalidOperationException("security event rendering");
                var connection = connectionRows.Children[0];
                securityTabs.SelectedIndex = GatewayTab; securityTabs.SelectedIndex = DiagnosticsTab; RenderSecurityTab();
                if (!ReferenceEquals(connection, connectionRows.Children[0])) throw new InvalidOperationException("unchanged security tab rebuilt");
                securityBusy=true;securityPendingID=new string('c',32);securityPendingAction="security-refresh";
                using(var stale=JsonDocument.Parse("""{"request_id":"dddddddddddddddddddddddddddddddd","action":"security-refresh","problem":"stale"}"""))UpdateSecurity(stale.RootElement);
                if(!securityBusy)throw new InvalidOperationException("stale security reply settled pending request");
                using(var failure=JsonDocument.Parse("""{"request_id":"cccccccccccccccccccccccccccccccc","action":"security-refresh","problem":"Example read error"}"""))UpdateSecurity(failure.RootElement);
                if(securityBusy||!securityRefresh!.IsEnabled||connectionRows.Children[0]!=connection||!securityProblem.IsVisible)throw new InvalidOperationException("security failure must retain observations and recover controls");
                FailSecurityRequest("Example timeout");
                if(securityBusy||!securityRefresh!.IsEnabled||connectionRows.Children[0]!=connection)throw new InvalidOperationException("security timeout recovery");
                if(i==0){SeedSecurityPreview();securityTabs.SelectedIndex=DiagnosticsTab;RenderSecurityTab();
                    var groupLabels=usbRows.Children.OfType<Border>().Where(b=>b.Child is TextBlock).Select(b=>((TextBlock)b.Child!).Text).ToArray();
                    if(!groupLabels.SequenceEqual(new[]{"輸入裝置 · 2","儲存裝置 · 1","網路裝置 · 1","控制裝置 · 1","其他與未知裝置 · 1"}))throw new InvalidOperationException("USB grouping must put input first and unknown last");
                    var usbVisuals=Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(usbRows).ToArray();
                    if(usbVisuals.OfType<Expander>().Any())throw new InvalidOperationException("technical USB details must stay behind info icon");
                    var infoButtons=usbVisuals.OfType<Button>().Where(b=>b.Flyout is Flyout).ToArray();
                    if(infoButtons.Length!=6||infoButtons.Any(b=>((Flyout)b.Flyout!).Content is not StackPanel panel||!panel.Children.OfType<SelectableTextBlock>().Any()))throw new InvalidOperationException("USB info must be accessible and selectable");
                    var usbTexts=usbVisuals.OfType<TextBlock>().Select(t=>t.Text??"").ToArray();
                    if(!usbTexts.Contains("鍵盤")||!usbTexts.Contains("滑鼠")||!usbTexts.Contains("E: · 工作資料")||!usbTexts.Any(t=>t.StartsWith("可用 420 GB / 999 GB"))||!usbTexts.Contains("F: · 備份")||!usbTexts.Any(t=>t.Contains("尚未提供")))throw new InvalidOperationException("USB product/volume labels or null capacity rendering");
                    var bars=usbVisuals.OfType<ProgressBar>().ToArray();
                    if(usbTexts.Count(t=>t=="USB 版本尚未取得")!=5)throw new InvalidOperationException("unknown USB version must appear only for devices with no other facts");
                    if(bars.Length!=1 || Math.Abs(bars[0].Value-100.0*579/999)>0.01 || !usbTexts.Any(t=>t.Contains("USB 3.2")))throw new InvalidOperationException("USB speed and occupied ratio rendering");
                    if(USBUsedPercent(100,0,true)!=100 || USBUsedPercent(100,100,true)!=0 || USBUsedPercent(0,0,true)!=null || USBUsedPercent(100,101,true)!=null || USBUsedPercent(100,0,false)!=null)throw new InvalidOperationException("storage full, empty, invalid and unknown capacity semantics");
                    SaveSecurityPreview(securityWindow!,"usb-link-security-0140.png",true);
                    var firstInfo=(Flyout)infoButtons[0].Flyout!;firstInfo.ShowAt(infoButtons[0]);securityWindow!.UpdateLayout();
                    if(!firstInfo.IsOpen)throw new InvalidOperationException("USB info flyout did not open");
                    var infoContent=(Control)firstInfo.Content!;infoContent.UpdateLayout();
                    if(infoContent.Bounds.Width>0&&infoContent.Bounds.Height>0){using var bitmap=new Avalonia.Media.Imaging.RenderTargetBitmap(new PixelSize((int)Math.Ceiling(infoContent.Bounds.Width),(int)Math.Ceiling(infoContent.Bounds.Height)));bitmap.Render(infoContent);bitmap.Save(System.IO.Path.Combine(System.IO.Path.GetTempPath(),"usb-link-device-info-0140.png"));}
                    firstInfo.Hide();
                    var usbScroll=usbVisuals.OfType<ScrollViewer>().FirstOrDefault()??Avalonia.VisualTree.VisualExtensions.GetVisualAncestors(usbRows).OfType<ScrollViewer>().First();
                    usbScroll.Offset=new Vector(0,250);securityWindow.UpdateLayout();SaveSecurityPreview(securityWindow,"usb-link-storage-0140.png",true);
                    usbScroll.Offset=new Vector(0,usbScroll.Extent.Height);securityWindow.UpdateLayout();SaveSecurityPreview(securityWindow,"usb-link-security-lower-0140.png",true);

                }
                securityWindow!.Close();
                if (securityWindow != null) throw new InvalidOperationException("security close lifecycle");
            }
            for(var i=0;i<3;i++){
                OpenSMBManager();
                using var folders=JsonDocument.Parse("""
                {"folders":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaa","name":"Documents","path":"C:\u005cUsers\u005cExample\u005cDocuments"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbb","name":"Media","path":"D:\u005cMedia"}],"problem":""}
                """);
                UpdateShareFolders(folders.RootElement);
                if(shareFolderRows.Children.Count!=2)throw new InvalidOperationException("multi-folder rendering");
                if(i==0)SaveSecurityPreview(shareFoldersWindow!,"usb-link-shares-0.8.7.png");
                shareFoldersWindow!.Close();if(shareFoldersWindow!=null)throw new InvalidOperationException("share close lifecycle");
            }
            OpenSecurity(GatewayTab);
            using(var signedApps=JsonDocument.Parse("""{"active_links":1,"grants":[{"path":"C:\u005cPrograms\u005cTrusted.exe","decision":"allow"},{"path":"C:\u005cPrograms\u005cChanged.exe","decision":"block"},{"path":"C:\u005cPrograms\u005cUnsigned.exe","decision":"allow"}],"problem":""}"""))UpdateGateway(signedApps.RootElement);
            securityWindow!.UpdateLayout();
            var signatureLabels=Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(gatewayRows).OfType<TextBlock>().Where(t=>t.Text?.StartsWith("數位簽章：")==true).ToArray();
            if(signatureLabels.Length!=3)throw new InvalidOperationException("all gateway EXEs need signature status");
            var signerFixtures=new[]{("Valid","Example publisher"),("HashMismatch","Claimed publisher"),("NotSigned","")};
            for(var i=0;i<3;i++)ShowSignature(signatureLabels[i],ExecutableSignature.Parse(JsonSerializer.Serialize(new{status=signerFixtures[i].Item1,publisher=signerFixtures[i].Item2})));
            if(signatureLabels[1].Foreground is not SolidColorBrush red||red.Color!=Color.Parse(Program.DarkPreview ? "#FF99A4" : "#C42B1C")||!signatureLabels[0].Text!.Contains("Example publisher"))throw new InvalidOperationException("signer and red invalid warning must be visible");
            var revoke=Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(gatewayRows).OfType<Button>().First(b=>b.Content is Control{} c&&Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(c).Prepend(c).OfType<TextBlock>().Any(t=>t.Text=="撤銷授權"));
            revoke.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            var revokeDialog=securityWindow.OwnedWindows.SingleOrDefault(w=>w.Title=="USB Link · 撤銷授權？")??throw new InvalidOperationException("revoking a grant must ask first");
            var revokeButtons=Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(revokeDialog).OfType<Button>().ToArray();
            var revokeConfirm=revokeButtons.Single(b=>Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(b).OfType<TextBlock>().Any(t=>t.Text=="撤銷授權"));
            if(gatewayRevoked!=""||revokeConfirm.Background is not ISolidColorBrush fill||fill.Color==Color.Parse(Program.DarkPreview ? "#FF99A4" : "#C42B1C"))throw new InvalidOperationException("revoke confirmation must not send before confirming or use the destructive red");
            if(!Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(revokeDialog).OfType<TextBlock>().Any(t=>t.Text?.Contains("再次詢問")==true))throw new InvalidOperationException("revoke confirmation must say the program is asked again");
            revokeButtons.Single(b=>Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(b).OfType<TextBlock>().Any(t=>t.Text=="取消")).RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            if(securityWindow.OwnedWindows.Count!=0||gatewayRevoked!="")throw new InvalidOperationException("cancelling the revoke confirmation must not revoke");
            revoke.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(securityWindow.OwnedWindows.Single()).OfType<Button>().Single(b=>Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(b).OfType<TextBlock>().Any(t=>t.Text=="撤銷授權")).RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            if(securityWindow.OwnedWindows.Count!=0||gatewayRevoked!=@"C:\Programs\Trusted.exe")throw new InvalidOperationException("confirming the revoke dialog must revoke the selected program");
            SaveSecurityPreview(securityWindow,"usb-link-gateway-signatures-0138.png");
            securityWindow.Close();
            using(var gateway=JsonDocument.Parse("""{"active_links":1,"grants":[{"path":"C:\u005cPrograms\u005cExample.exe","decision":"allow"}],"problem":""}""")){UpdateGateway(gateway.RootElement);if(gatewayRows.Children.Count!=1)throw new InvalidOperationException("gateway grants");}
            using (var firstRequest = JsonDocument.Parse("""{"request":{"id":"aaaaaaaaaaaaaaaaaaaaaaaa","path":"C:\u005cPrograms\u005cExample.exe","direction":"outbound","protocol":"UDP","remote":"10.6.9.2:4000"}}"""))
            using (var secondRequest = JsonDocument.Parse("""{"request":{"id":"bbbbbbbbbbbbbbbbbbbbbbbb","path":"C:\u005cPrograms\u005cOther.exe","direction":"outbound","protocol":"TCP","remote":"10.6.9.2:4001"}}"""))
            {
                ShowGatewayRequest(firstRequest.RootElement);
                var firstPrompt = gatewayPrompt ?? throw new InvalidOperationException("gateway prompt missing");
                ShowGatewayRequest(secondRequest.RootElement);
                ShowGatewayRequest(secondRequest.RootElement);
                if (gatewayPrompt != firstPrompt || gatewayRequests.Count != 1) throw new InvalidOperationException("permission requests must queue and deduplicate");
                SaveSecurityPreview(firstPrompt, "usb-link-permission-0.8.7.png");
                firstPrompt.Close();
                var secondPrompt = gatewayPrompt ?? throw new InvalidOperationException("queued permission request did not open");
                if (secondPrompt == firstPrompt || gatewayRequests.Count != 0) throw new InvalidOperationException("permission request queue did not advance");
                secondPrompt.Close();
                if (gatewayPrompt != null) throw new InvalidOperationException("gateway prompt close");
            }
            foreach(var sample in new[]{("Valid","Publisher","valid"),("NotSigned","","unsigned"),("HashMismatch","Claimed publisher","invalid"),("NotTrusted","Claimed publisher","untrusted"),("UnknownError","","unverified"),("Valid","","unverified"),("unexpected","Publisher","unverified")}){
                var signature=ExecutableSignature.Parse(JsonSerializer.Serialize(new{status=sample.Item1,publisher=sample.Item2}));
                if((signature.Status is "invalid" or "untrusted")&&signature.Tone!="Error")throw new InvalidOperationException("invalid signatures must warn in red");
                if(signature.Status!=sample.Item3)throw new InvalidOperationException("signature state mapping");
                if(signature.Status!="valid"&&signature.Display.Contains("已驗證簽署者"))throw new InvalidOperationException("untrusted signer labeled verified");
            }
            if(ExecutableSignature.Parse("invalid JSON").Status!="unverified")throw new InvalidOperationException("malformed signature result accepted");
            if(ExecutableSignature.Parse(JsonSerializer.Serialize(new{status="Valid",publisher=new string('x',257)})).Status!="unverified")throw new InvalidOperationException("oversized signer accepted");
            if(ExecutableSignature.Parse(JsonSerializer.Serialize(new{status="Valid",publisher="Example\n\u202E"})).Publisher!="Example")throw new InvalidOperationException("signer control characters retained");
            var (hotspot,hotspotCode)=Friendly.Explain("INTERNET_MOBILE_HOTSPOT_CONFLICT");
            if(hotspotCode!="INTERNET_MOBILE_HOTSPOT_CONFLICT"||hotspot.Contains("INTERNET_")||!hotspot.Contains("行動熱點"))throw new InvalidOperationException("known code must become an actionable sentence and stay available");
            var (unknown,unknownCode)=Friendly.Explain("FIREWALL_SOMETHING_NEW: 規則 A");
            if(unknownCode!="FIREWALL_SOMETHING_NEW"||unknown.Contains("FIREWALL_")||!unknown.Contains("規則 A"))throw new InvalidOperationException("unknown code must fall back to a readable family sentence");
            if(Friendly.Explain("讀取失敗") is not ("讀取失敗",""))throw new InvalidOperationException("plain text must pass through");
            var notice=new Notice();notice.Show("Warn","0x80096010");
            if(notice.Text.Contains("Windows 回報")==false||!notice.Text.Contains("0x80096010"))throw new InvalidOperationException("HRESULT must be translated with the code kept");
            Console.WriteLine("SECURITY_UI_SMOKE_OK");
            (Application.Current?.ApplicationLifetime as Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)?.Shutdown(0);
        } catch (Exception e) {
            Console.Error.WriteLine("SECURITY_UI_SMOKE_FAILED: " + e.Message);
            (Application.Current?.ApplicationLifetime as Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)?.Shutdown(1);
        }
    }
    void SaveSecurityPreview(Window? window,string name,bool usb=false){
        if(!Program.SecuritySmoke)return;
        if(window is null)throw new InvalidOperationException("Security preview window is unavailable");
        if(usb){var tabs=Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<TabControl>().FirstOrDefault();if(tabs!=null)tabs.SelectedIndex=DiagnosticsTab;}
        window.UpdateLayout();
        using var bitmap=new Avalonia.Media.Imaging.RenderTargetBitmap(new PixelSize((int)window.Bounds.Width,(int)window.Bounds.Height),new Vector(96,96));
        bitmap.Render(window);bitmap.Save(System.IO.Path.Combine("/private/tmp",name));
    }
    void SeedSecurityPreview()
    {
        OpenSecurity(GatewayTab);
        using var sample = JsonDocument.Parse("""
        {"mode":"介面預覽 · 範例資料，不代表實機防護狀態","problem":"","rules":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","application":{"path":"C:\\Program Files\\Example\\Browser.exe"},"action":"allow","direction":"outbound","protocol":"tcp","remote":"any","port":443,"state":"applied"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","application":{"path":"C:\\Programs\\Example.exe"},"action":"block","direction":"outbound","protocol":"any","remote":"any","port":0,"state":"error","error":"FIREWALL_RULE_NOT_EFFECTIVE"}],"connections":[{"pid":1234,"path":"C:\\Program Files\\Example\\Browser.exe","local":"10.6.9.1:52000","remote":"203.0.113.1:443"}],"usb_devices":[{"name":"未識別裝置（範例）","types":["unknown"],"vid":"1111","pid":"0001"},{"name":"Portable SSD（範例）","types":["storage"],"usb":{"specification":"USB 3.2","speed":"10 Gbps 或以上（SuperSpeedPlus）","port_protocols":"USB 3.x"},"vid":"1111","pid":"0002","storage":[{"model":"Portable SSD（範例）","bytes":1000000000000,"volumes":[{"name":"工作資料","mount":"E:","bytes":999000000000,"free_bytes":420000000000,"space_known":true},{"name":"備份","mount":"F:","space_known":false}]}]},{"name":"G610（範例）","display_kind":"keyboard","types":["composite","keyboard","hid"],"vid":"046D","pid":"C333","node_count":5,"merged_roots":2,"location":"PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(3)"},{"name":"G903（範例）","display_kind":"mouse","types":["composite","keyboard","mouse","hid"]},{"name":"ASUS Aura 燈光控制器（範例）","display_kind":"lighting","types":["hid"],"vid":"0B05","pid":"1939","description":"依 VID/PID 識別為 ASUS 主板燈光控制介面（HID）。"},{"name":"Mac · USB Link 連線介面（範例）","display_kind":"link","types":["composite","network"]}]}
        """);
        UpdateSecurity(sample.RootElement);
    }

    PageHost? securityWindow;
    StackPanel firewallRows = new() { Spacing = 12 }, connectionRows = new() { Spacing = 12 }, usbRows = new() { Spacing = 12 };
    StatusPill? fwAllowPill, fwBlockPill, fwWarnPill, diagUsbPill, diagTcpPill;
    Control? diagUsbSection, diagTcpSection, diagDivider;
    readonly StackPanel overviewUsbRows = new() { Spacing = 4 };
    readonly TextBlock overviewUsbCount = Label("USB 裝置", Scale.Subheadline, FontWeight.SemiBold);
    Notice securityProblem = new();
    TextBlock securityCount = Label("正在讀取 USB 授權…", Scale.Caption, key: "Subtle");
    string securityObservationFooter = "正在讀取安全資料…";
    Button? discardPendingButton;
    bool securityBusy;
    string securityPendingID = "", securityPendingAction = "";
    DispatcherTimer? securityTimer;
    Button? securityRefresh;
    TabControl? securityTabs;
    JsonElement securitySnapshot;
    readonly HashSet<int> renderedSecurityTabs = new();

    static string Text(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    static IEnumerable<JsonElement> Entries(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Array ? v.EnumerateArray().ToArray() : Array.Empty<JsonElement>();

    void SyncSecurityFooter()
    {
        if (securityTabs == null) return;
        securityCount.Text = securityTabs.SelectedIndex == GatewayTab ? gatewayFooterText : securityObservationFooter;
        ToolTip.SetTip(securityCount, securityCount.Text);
    }

    void SendSecurity(object request)
    {
        var previewBody = JsonSerializer.SerializeToElement(request);
        var reqAction = Text(previewBody, "action");
        if (preview) { if (reqAction != "security-refresh") securityProblem.Show("Busy", "介面預覽，不會執行系統操作。"); return; }
        if (securityBusy) return;
        var body=JsonSerializer.SerializeToElement(request).EnumerateObject().ToDictionary(p=>p.Name,p=>(object?)p.Value.Clone());
        var action=((JsonElement)body["action"]!).GetString()??"";
        if (securityWindow == null && action != "security-refresh") return;
        securityBusy = true;
        if (securityRefresh != null) securityRefresh.IsEnabled = false;
        securityPendingID=Guid.NewGuid().ToString("N");securityPendingAction=action;
        body["request_id"]=securityPendingID;
        securityTimer?.Stop();var id=securityPendingID;var timer=new DispatcherTimer{Interval=TimeSpan.FromSeconds(60)};securityTimer=timer;
        timer.Tick+=(_,_)=>{timer.Stop();if(securityPendingID==id)FailSecurityRequest("等待 Windows 安全資料回覆逾時。操作結果尚未確認，請重新整理核對。");};timer.Start();
        if (securityWindow != null) securityCount.Text = "正在讀取或更新安全設定…";
        DesktopClient.SendRaw(JsonSerializer.Serialize(body)); 
    }
    // Tab order of the security window: the task manager comes first.
    internal const int TasksTab = 0, GatewayTab = 1, FirewallTab = 2, OpenSSHTab = 3, DiagnosticsTab = 4;
    TaskManagerView? taskManager;
    /// Opens the security window on `tab` (the task manager by default), or brings the open one to that tab.
    void OpenSecurity(int tab = TasksTab)
    {
        if (securityWindow != null) { if (securityTabs != null) securityTabs.SelectedIndex = tab; securityWindow.Activate(); return; }
        if (!securityBusy) securityPendingID = securityPendingAction = "";
        renderedSecurityTabs.Clear();
        // Closed window children retain logical parents. Recreate the controls
        // instead of attaching the same instances to a second window.
        firewallRows = new() { Spacing = 10 }; connectionRows = new() { Spacing = 10 }; usbRows = new() { Spacing = 10 };
        securityProblem = new();
        securityCount = Label("正在讀取 USB 授權…", Scale.Caption, key: "Subtle");
        discardPendingButton = Action("移除未完成規則", () => ConfirmSecurity("移除未完成規則", "將移除這項未完成操作所屬的 USB Link 規則。原有應用程式規則也可能一併移除。", () => SendSecurity(new { action = "firewall-discard-pending" }), "移除"), danger: true);
        discardPendingButton.IsVisible = false;
        var refresh = securityRefresh = IconButton(Icons.Retry, "重新整理目前分頁", RefreshSecuritySection);
        refresh.IsEnabled = !securityBusy;
        var proxy = VPNControlBar();
        var tasks = taskManager = new TaskManagerView(preview, vpnDraft, SetVPNRule, RefreshSecuritySection, VPNProgramActions());
        var programs = Rows("Auto,*", proxy, tasks.View);

        // Windows Firewall summary banner + rules scroll list
        fwAllowPill = new StatusPill("允許 0", Scale.Caption); fwAllowPill.Set("Ok");
        fwBlockPill = new StatusPill("阻止 0", Scale.Caption); fwBlockPill.Set("Idle");
        fwWarnPill = new StatusPill("異常 0", Scale.Caption) { IsVisible = false };
        var fwBanner = Card(Columns("Auto,*,Auto",
            IconTile.Solid(Icons.Shield, "TileOrange", 36),
            WithMargin(Column(4,
                Row(8, Label("Windows 防火牆應用程式規則", Scale.Section, FontWeight.SemiBold), fwAllowPill, fwBlockPill, fwWarnPill),
                Hint("規則立即寫入 Windows 防火牆；既有系統規則仍共同生效，阻止規則優先於允許規則。")), new Thickness(12, 0)),
            Action("新增規則", PickFirewallProgram, Icons.Plus, primary: true)), new Thickness(16, 12));
        fwBanner.Margin = new Thickness(0, 6, 0, 12);
        var firewall = Rows("Auto,*", fwBanner, new ScrollViewer { Content = firewallRows, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled });

        // Diagnostics overview + quick scope filter + USB & TCP lists
        diagUsbPill = new StatusPill("USB 裝置 0", Scale.Caption); diagUsbPill.Set("Accent");
        diagTcpPill = new StatusPill("TCP 連線 0", Scale.Caption); diagTcpPill.Set("Ok");
        var scopeButtons = new List<(int Scope, Button Btn, TextBlock Lbl)>();
        var scopeTrack = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        void SetDiagScope(int s)
        {
            if (diagUsbSection != null) diagUsbSection.IsVisible = s != 2;
            if (diagTcpSection != null) diagTcpSection.IsVisible = s != 1;
            if (diagDivider != null) diagDivider.IsVisible = s == 0;
            foreach (var (sc, b, l) in scopeButtons)
            {
                var on = sc == s;
                b.Res(Button.BackgroundProperty, on ? "PrimaryFill" : "Transparent");
                l.Res(TextBlock.ForegroundProperty, on ? "PrimaryInk" : "Muted");
                l.FontWeight = on ? FontWeight.SemiBold : FontWeight.Medium;
            }
        }
        foreach (var (sc, labelText) in new[] { (0, "全部顯示"), (1, "只看 USB"), (2, "只看 TCP") })
        {
            var scVal = sc;
            var lbl = Label(labelText, Scale.Caption, FontWeight.Medium, "Muted");
            var btn = new Button
            {
                Content = lbl, Height = 24, Padding = new Thickness(10, 0), CornerRadius = new CornerRadius(12),
                BorderThickness = new Thickness(0), Cursor = new Cursor(StandardCursorType.Hand),
                VerticalAlignment = VerticalAlignment.Center, VerticalContentAlignment = VerticalAlignment.Center
            }.Res(Button.BackgroundProperty, "Transparent");
            AutomationProperties.SetName(btn, "診斷範圍：" + labelText);
            btn.Click += (_, _) => SetDiagScope(scVal);
            scopeButtons.Add((scVal, btn, lbl));
            scopeTrack.Children.Add(btn);
        }
        var scopeCapsule = new Border
        {
            Child = scopeTrack, Padding = new Thickness(2), CornerRadius = new CornerRadius(14), BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");

        var diagHeaderCard = Card(Columns("Auto,*,Auto",
            IconTile.Solid(Icons.Globe, "TileTeal", 36),
            WithMargin(Column(4,
                Row(8, Label("實體 USB 拓撲與活躍 TCP 觀測", Scale.Section, FontWeight.SemiBold), diagUsbPill, diagTcpPill),
                Hint("整合 Windows 硬體協商速率、隨身碟磁區空間與即時本機 TCP 連線端點。")), new Thickness(12, 0)),
            scopeCapsule), new Thickness(16, 12));

        diagUsbSection = Column(10,
            Row(8, Icons.Make(Icons.Usb, 16, "Accent"), Label("USB 裝置", Scale.Title3, FontWeight.SemiBold), Hint("依實體裝置分組，點右側 ⓘ 查看硬體節點與 VID/PID 詳情。", "Muted", Scale.Caption)),
            usbRows);
        diagDivider = WithMargin(Rule(), new Thickness(0, 4));
        diagTcpSection = Column(10,
            Row(8, Icons.Make(Icons.Globe, 16, "Accent"), Label("目前 TCP 連線", Scale.Title3, FontWeight.SemiBold), Hint("顯示取樣瞬間的活躍 TCP 端點，USB 專線網段自動標示。", "Muted", Scale.Caption)),
            connectionRows);
        SetDiagScope(0);

        var diagnosticSections = Column(14, diagHeaderCard, diagUsbSection, diagDivider, diagTcpSection);
        diagnosticSections.Margin = new Thickness(0, 6, 0, 20);
        var diagnostics = new ScrollViewer { Content = diagnosticSections, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };

        var tabs = new TabControl { ItemsSource = new[] {
            new TabItem { Header = "程式規則", Content = programs },
            new TabItem { Header = "USB 直連", Content = GatewayPanel() },
            new TabItem { Header = "Windows 防火牆", Content = firewall },
            new TabItem { Header = "OpenSSH", Content = OpenSSHPanel() },
            new TabItem { Header = "連線診斷", Content = diagnostics }
        }};
        tabs.Resources["TabItemHeaderFontSize"] = Scale.Body;
        securityTabs = tabs;
        tabs.SelectionChanged += (_, e) => {
            if (!ReferenceEquals(e.Source, tabs)) return;
            if (tabs.SelectedIndex == GatewayTab ||
                (tabs.SelectedIndex == OpenSSHTab && !sshBusy && (!sshLoaded || sshSnapshot.ValueKind != JsonValueKind.Object)) ||
                ((tabs.SelectedIndex == FirewallTab || tabs.SelectedIndex == DiagnosticsTab) && securitySnapshot.ValueKind == JsonValueKind.Undefined))
                RefreshSecuritySection();
            SyncTaskManager();
            RenderSecurityTab();
            SyncSecurityFooter();
        };
        foreach (var rows in new[] { firewallRows, connectionRows, usbRows }) rows.Children.Add(EmptyState.Make(Icons.Shield, "正在讀取安全資料…"));
        var window = securityWindow = NewPage("security", "安全管理", 860, 800, keepAlive: true);
        window.Content = AppWindow.Page(
            AppWindow.Header("安全管理", (TextBlock?)null, refresh),
            tabs,
            securityCount,
            Column(8, securityProblem, discardPendingButton));
        window.KeyDown += (_, e) => {
            if (e.KeyModifiers == KeyModifiers.Alt)
            {
                var altIdx = e.Key switch { Key.D1 => 0, Key.D2 => 1, Key.D3 => 2, Key.D4 => 3, Key.D5 => 4, _ => -1 };
                if (altIdx >= 0) { tabs.SelectedIndex = altIdx; e.Handled = true; return; }
            }
            if (tabs.SelectedIndex == TasksTab && tasks.HandleKey(e)) e.Handled = true;
        };
        window.Closed += (_, _) => {
            taskManager?.Dispose(); taskManager = null;
            if (securityPendingAction != "security-refresh")
            {
                securityTimer?.Stop(); securityPendingID = securityPendingAction = ""; securityBusy = false;
            }
            fwAllowPill = fwBlockPill = fwWarnPill = diagUsbPill = diagTcpPill = null;
            diagUsbSection = diagTcpSection = diagDivider = null;
            CloseGatewayPanel(); CloseOpenSSH(); CloseVPNPanel();
            window.Content = null; securityWindow = null; securityTabs = null; securitySnapshot = default; renderedSecurityTabs.Clear();
        };
        window.Show(this);
        tabs.SelectedIndex = tab; SyncTaskManager(); if (securitySnapshot.ValueKind == JsonValueKind.Object) RenderSecurityTab(); SyncSecurityFooter(); if (!vpnLoaded) RequestVPN("vpn-refresh");
    }
    /// The task manager samples only while its tab is selected; the footer line belongs to the other tabs.
    void SyncTaskManager()
    {
        if (securityTabs == null || taskManager == null) return;
        var onTasks = securityWindow is { IsVisible: true } && securityTabs.SelectedIndex == TasksTab;
        if (securityRefresh != null)
            securityRefresh.IsVisible = !onTasks && securityTabs.SelectedIndex != OpenSSHTab;
        securityCount.IsVisible = !onTasks && securityTabs.SelectedIndex != OpenSSHTab;
        if (onTasks && IsVisible && WindowState != WindowState.Minimized) taskManager.Activate(); else taskManager.Deactivate();
    }
    void RefreshSecuritySection()
    {
        switch (securityTabs?.SelectedIndex)
        {
            case GatewayTab:
                GatewayRequest(new { action = "gateway-refresh" });
                break;
            case TasksTab:
                taskManager?.Refresh(); RequestVPN("vpn-refresh");
                break;
            case FirewallTab:
            case DiagnosticsTab:
                SendSecurity(new { action = "security-refresh" });
                break;
            case OpenSSHTab:
                SSHRequest("openssh-refresh");
                break;
        }
    }

    void ConfirmSecurity(string title, string message, Action yes, string confirm = "確認")
    {
        if (securityWindow == null || securityBusy) return;
        AppWindow.Confirm(securityWindow, title, message, confirm, yes, danger: confirm != "確認" && confirm != "更改");
    }
    async void PickFirewallProgram()
    {
        if (securityWindow == null || securityBusy) return;
        var owner = securityWindow;
        try {
            var files = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "選擇應用程式", AllowMultiple = false, FileTypeFilter = new[] { new FilePickerFileType("Windows 應用程式") { Patterns = new[] { "*.exe" } } } });
            var path = files.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(path) && securityWindow == owner) EditFirewall(path);
        } catch (Exception) { securityProblem.Show("Warn", "無法開啟程式選擇器。"); }
    }
    void EditFirewall(string path)
    {
        if (securityWindow is not { } page || securityBusy) return;
        var direction = new ComboBox { ItemsSource = new[] { "出站連線", "入站連線" }, SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        var protocol = new ComboBox { ItemsSource = new[] { "所有協定", "TCP", "UDP" }, SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        var remote = new TextBox { Text = "any", Watermark = "any、IP 位址或網段" };
        var port = new TextBox { Watermark = "留空：所有連接埠", IsEnabled = false };
        protocol.SelectionChanged += (_, _) => { port.IsEnabled = protocol.SelectedIndex != 0; if (!port.IsEnabled) port.Text = ""; };
        var problem = new Notice();
        Window? dialog = null;
        void Save(string decision) {
            ushort p = 0;
            if (!string.IsNullOrWhiteSpace(port.Text) && (!ushort.TryParse(port.Text, out p) || p == 0)) { problem.Show("Warn", "連接埠必須在 1–65535 之間。"); return; }
            var address = remote.Text?.Trim() ?? ""; if (address.Length == 0) address = "any";
            dialog!.Close();
            SendSecurity(new { action = "firewall-upsert", path, decision, direction = direction.SelectedIndex == 0 ? "outbound" : "inbound", protocol = protocol.SelectedIndex == 0 ? "any" : protocol.SelectedIndex == 1 ? "tcp" : "udp", remote = address, port = p });
        }
        var pair = Columns("*,*", Field("方向", direction), Field("協定", protocol)); pair.ColumnSpacing = 12;
        var buttons = Row(8, Action("取消", () => dialog!.Close()), Action("阻止", () => Save("block"), danger: true), Action("允許", () => Save("allow"), primary: true));
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        dialog = AppWindow.Dialog("新增應用程式規則", 560, Column(16, Label("新增應用程式規則", Scale.Title + 2, FontWeight.SemiBold), Hint(path, "Ink"),
            pair, Field("遠端位址", remote), Field("連接埠（出站：遠端；入站：本機）", port),
            Hint("規則會立即寫入 Windows 防火牆。程式檔案將核對雜湊；這不是數位簽章驗證。"), problem, buttons));
        _ = dialog.ShowDialog(page.Owner);
    }
    void UpdateSecurity(JsonElement d)
    {
        var id=Text(d,"request_id");
        if(id!=""&&(id!=securityPendingID||Text(d,"action")!=securityPendingAction)||id==""&&!preview)return;
        securityTimer?.Stop();securityPendingID=securityPendingAction="";securityBusy=false;if(securityRefresh!=null)securityRefresh.IsEnabled=true;
        if(id!="")ShareRequest(new{action="ui-result-ack",id,decision="security"});
        if(!d.TryGetProperty("rules",out _)||!d.TryGetProperty("connections",out _)||!d.TryGetProperty("usb_devices",out _)){
            FailSecurityRequest(Text(d,"problem") is {Length:>0} error?error:"Windows 安全資料回覆不完整。");
            if(Program.SecurityWireSmoke)ContinueSecurityWireSmoke();return;
        }
        var devices = Entries(d, "usb_devices").ToArray();
        RenderOverviewUSBDevices(devices);
        securitySnapshot = d.Clone(); renderedSecurityTabs.Clear();
        if (securityWindow == null) return;
        if (Text(d, "problem") is { Length: > 0 } issue) securityProblem.Show("Warn", issue); else securityProblem.Hide();
        var rules = Entries(d, "rules").ToArray();
        var connections = Entries(d, "connections").ToArray();
        if (discardPendingButton != null) discardPendingButton.IsVisible = rules.Any(e => Text(e, "state") == "pending");

        var allowRules = rules.Count(r => Text(r, "action") == "allow");
        var blockRules = rules.Length - allowRules;
        var issueRules = rules.Count(r => Text(r, "state") != "applied");
        fwAllowPill?.Set(allowRules > 0 ? "Ok" : "Idle", $"允許 {allowRules}");
        fwBlockPill?.Set(blockRules > 0 ? "Error" : "Idle", $"阻止 {blockRules}");
        if (fwWarnPill != null) { fwWarnPill.IsVisible = issueRules > 0; fwWarnPill.Set("Warn", $"待核對 {issueRules}"); }
        diagUsbPill?.Set("Accent", $"USB 裝置 {devices.Length}");
        diagTcpPill?.Set(connections.Length > 0 ? "Ok" : "Idle", $"TCP 連線 {connections.Length}");

        int Total(string key,int fallback)=>d.TryGetProperty(key,out var n)&&n.TryGetInt32(out var count)?count:fallback;
        securityObservationFooter = $"規則 {rules.Length}/{Total("rules_total",rules.Length)} · TCP {connections.Length}/{Total("connections_total",connections.Length)} · USB 裝置 {devices.Length}/{Total("usb_devices_total",devices.Length)} · {DateTime.Now:HH:mm:ss}";
        if(d.TryGetProperty("truncated",out var limited)&&limited.ValueKind==JsonValueKind.True)securityObservationFooter+=" · 顯示部分觀測資料";
        SyncSecurityFooter();
        RenderSecurityTab();
        if(Program.SecurityWireSmoke)ContinueSecurityWireSmoke();
    }
    void RenderOverviewUSBDevices(JsonElement[] devices)
    {
        overviewUsbCount.Text = devices.Length > 0 ? $"USB 裝置（{devices.Length}）" : "USB 裝置";
        overviewUsbRows.Children.Clear();
        foreach (var device in devices.OrderBy(USBGroup).ThenBy(d => Text(d, "name"), StringComparer.CurrentCultureIgnoreCase))
        {
            var name = Text(device, "name");
            if (name.Length == 0) name = "未命名 USB 裝置";
            var kind = USBDisplayKind(device);
            var usb = device.TryGetProperty("usb", out var connection) ? connection : default;
            var speed = USBText(usb, "speed");
            var glyph = Icons.Fixed(USBDeviceIcon(device), 16, "Muted");
            glyph.VerticalAlignment = VerticalAlignment.Center;
            var nameLabel = Label(name, Scale.Secondary, FontWeight.Medium);
            nameLabel.TextTrimming = TextTrimming.CharacterEllipsis;
            nameLabel.VerticalAlignment = VerticalAlignment.Center;
            var speedLabel = Hint(speed, "Muted", Scale.Caption);
            speedLabel.IsVisible = speed.Length > 0;
            speedLabel.TextTrimming = TextTrimming.CharacterEllipsis;
            speedLabel.MaxWidth = 180;
            speedLabel.VerticalAlignment = VerticalAlignment.Center;
            var row = Columns("Auto,*,Auto", glyph, nameLabel, speedLabel);
            row.ColumnSpacing = 8;
            ToolTip.SetTip(row, speed.Length > 0 ? $"{name}\n{kind} · {speed}" : $"{name}\n{kind}");
            overviewUsbRows.Children.Add(row);
        }
        if (overviewUsbRows.Children.Count == 0)
            overviewUsbRows.Children.Add(Hint(securityBusy && securitySnapshot.ValueKind != JsonValueKind.Object ? "正在掃描 USB 裝置…" : "尚未偵測到 USB 裝置", "Muted", Scale.Caption));
    }
    void FailSecurityRequest(string problem){
        securityTimer?.Stop();securityPendingID=securityPendingAction="";securityBusy=false;
        if(securityWindow==null)return;
        if(securityRefresh!=null)securityRefresh.IsEnabled=true;
        securityProblem.Show("Warn",problem);
        securityObservationFooter="安全資料尚未確認 · 可重新整理核對";
        SyncSecurityFooter();
        if(securitySnapshot.ValueKind!=JsonValueKind.Object)foreach(var rows in new[]{firewallRows,connectionRows,usbRows}){rows.Children.Clear();rows.Children.Add(EmptyState.Make(Icons.Warning,"未取得 Windows 安全資料","請按右上角的「重新整理」重試。"));}
    }
    void RenderSecurityTab()
    {
        var selected = securityTabs?.SelectedIndex ?? GatewayTab;
        var rulesVisible = selected == FirewallTab;
        var diagnosticsVisible = selected == DiagnosticsTab;
        if ((!rulesVisible && !diagnosticsVisible) || securitySnapshot.ValueKind != JsonValueKind.Object || !renderedSecurityTabs.Add(selected)) return;
        var rules = Entries(securitySnapshot, "rules").ToArray();
        var connections = Entries(securitySnapshot, "connections").ToArray();
        var devices = Entries(securitySnapshot, "usb_devices").ToArray();

        var allowRules = rules.Count(r => Text(r, "action") == "allow");
        var blockRules = rules.Length - allowRules;
        var issueRules = rules.Count(r => Text(r, "state") != "applied");
        fwAllowPill?.Set(allowRules > 0 ? "Ok" : "Idle", $"允許 {allowRules}");
        fwBlockPill?.Set(blockRules > 0 ? "Error" : "Idle", $"阻止 {blockRules}");
        if (fwWarnPill != null) { fwWarnPill.IsVisible = issueRules > 0; fwWarnPill.Set("Warn", $"待核對 {issueRules}"); }
        diagUsbPill?.Set("Accent", $"USB 裝置 {devices.Length}");
        diagTcpPill?.Set(connections.Length > 0 ? "Ok" : "Idle", $"TCP 連線 {connections.Length}");

        if (rulesVisible) firewallRows.Children.Clear();
        if (diagnosticsVisible) connectionRows.Children.Clear();
        if (diagnosticsVisible) usbRows.Children.Clear();
        if (rulesVisible) foreach (var r in rules) firewallRows.Children.Add(FirewallRuleCard(r));
        if (diagnosticsVisible)
        {
            foreach (var c in connections.Take(200))
                connectionRows.Children.Add(BuildTcpConnectionCard(c));
        }
        if (diagnosticsVisible) RenderUSBDevices(devices);
        if (rulesVisible && rules.Length == 0) firewallRows.Children.Add(securitySnapshot.TryGetProperty("rules_unavailable",out var unavailable)&&unavailable.ValueKind==JsonValueKind.True
            ? EmptyState.Make(Icons.Warning, "未取得完整規則列表", "請查看上方的讀取錯誤，再按「重新整理」。")
            : EmptyState.Make(Icons.Shield, "尚無應用程式規則", "按「新增規則」選擇程式後，將由 Windows 防火牆執行。"));
        if (diagnosticsVisible && connections.Length == 0) connectionRows.Children.Add(EmptyState.Make(Icons.Globe, "目前沒有 TCP 連線", "若上方出現讀取錯誤，請先處理後再重新整理。"));
        if (diagnosticsVisible && devices.Length == 0) usbRows.Children.Add(EmptyState.Make(Icons.Usb, "目前沒有 USB 裝置", "若上方出現讀取錯誤，請先處理後再重新整理。"));
    }

    Border BuildTcpConnectionCard(JsonElement c)
    {
        var path = Text(c, "path");
        var name = path.Length == 0 ? "無法讀取程式路徑" : TaskManagerView.VPNFileName(path);
        var pid = c.TryGetProperty("pid", out var p) ? p.ToString() : "?";
        var local = Text(c, "local");
        var remote = Text(c, "remote");
        var isUsbSubnet = local.StartsWith("10.6.9.", StringComparison.Ordinal) || local.StartsWith("10.6.10.", StringComparison.Ordinal) ||
                          remote.StartsWith("10.6.9.", StringComparison.Ordinal) || remote.StartsWith("10.6.10.", StringComparison.Ordinal);

        var pidPill = new Border
        {
            CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5),
            Child = Label("PID " + pid, Scale.Footnote, FontWeight.SemiBold, "Muted")
        }.Res(Border.BackgroundProperty, "IdleSoft");

        var titleRow = Row(8, Label(name, Scale.Body, FontWeight.SemiBold), pidPill);
        if (isUsbSubnet)
        {
            titleRow.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(99), Padding = new Thickness(7, 1.5),
                Child = Label("USB 網段關聯", Scale.Footnote, FontWeight.SemiBold, "Accent")
            }.Res(Border.BackgroundProperty, "AccentSoft"));
        }

        var localMono = Label(local, Scale.Secondary, FontWeight.Medium);
        localMono.FontFamily = new FontFamily(Palette.MonoStack);
        var remoteMono = Label(remote, Scale.Secondary, FontWeight.SemiBold, "Ink");
        remoteMono.FontFamily = new FontFamily(Palette.MonoStack);
        var endpointBar = SubCard(Row(8,
            Label("本機", Scale.Caption, key: "Subtle"), localMono,
            Icons.Make(Icons.ArrowRight, 13, "Accent"),
            Label("遠端", Scale.Caption, key: "Subtle"), remoteMono), new Thickness(10, 6));

        var copyConn = IconButton(Icons.Copy, "複製連線資訊", () => Copy($"{name} (PID {pid}) {local} -> {remote}", "TCP 連線資訊"));
        copyConn.Width = copyConn.Height = 28;

        var iconFrame = new Border
        {
            Width = 34, Height = 34, CornerRadius = new CornerRadius(9),
            Child = path.Length > 0
                ? new ProgramIconView(path) { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
                : Icons.Make(Icons.Globe, 18, "Accent")
        }.Res(Border.BackgroundProperty, "AccentSoft");

        var head = Columns("Auto,*,Auto",
            iconFrame,
            WithMargin(Column(2, titleRow, Hint(path.Length > 0 ? path : "系統或受保護進程", "Muted", Scale.Caption)), new Thickness(12, 0)),
            copyConn);
        foreach (var ch in head.Children) ch.VerticalAlignment = VerticalAlignment.Center;

        return Card(Column(8, head, endpointBar), new Thickness(16, 10));
    }

    static Border MetaChip(string text, bool mono = false)
    {
        var lbl = Label(text, Scale.Caption, FontWeight.SemiBold, "Ink");
        if (mono) lbl.FontFamily = new FontFamily(Palette.MonoStack);
        return new Border
        {
            CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 2.5), BorderThickness = new Thickness(1),
            Child = lbl
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
    }

    Border FirewallRuleCard(JsonElement r)
    {
        var path = Text(r.GetProperty("application"), "path"); var id = Text(r, "id"); var decision = Text(r, "action");
        var direction = Text(r, "direction"); var protocol = Text(r, "protocol"); var remote = Text(r, "remote"); var port = r.GetProperty("port").GetUInt16();
        var allow = decision == "allow";
        void Set(string value) => ConfirmSecurity("變更規則", $"{path}\n\n將此規則改為{(value == "allow" ? "允許" : "阻止")}。", () => SendSecurity(new { action = "firewall-upsert", id, decision = value, direction, protocol, remote, port }), "更改");
        var state = new StatusPill(Text(r, "state") == "applied" ? "已核對生效" : Text(r, "state") == "error" ? "核對未通過" : "操作未完成", Scale.Caption);
        state.Set(Text(r, "state") == "applied" ? "Ok" : Text(r, "state") == "error" ? "Error" : "Warn");
        var decisionPill = new StatusPill(allow ? "允許" : "阻止", Scale.Caption); decisionPill.Set(allow ? "Ok" : "Error");

        var copyBtn = IconButton(Icons.Copy, "複製程式路徑", () => Copy(path, "程式路徑"));
        copyBtn.Width = copyBtn.Height = 28;
        var trailing = Row(6, decisionPill, state, copyBtn);

        var chips = new WrapPanel { ItemSpacing = 6, LineSpacing = 6 };
        chips.Children.Add(MetaChip(direction == "outbound" ? "↗ 出站連線" : "↙ 入站連線"));
        chips.Children.Add(MetaChip("協定 " + protocol.ToUpperInvariant(), mono: true));
        chips.Children.Add(MetaChip("遠端 " + remote, mono: true));
        chips.Children.Add(MetaChip(port == 0 ? "所有連接埠" : $"連接埠 {port}", mono: port != 0));

        var actions = Row(8,
            Action(allow ? "改為阻止" : "改為允許", () => Set(allow ? "block" : "allow")),
            Action("移除規則", () => ConfirmSecurity("移除規則", path + "\n\n移除後，程式將依 Windows 其他規則與預設設定聯網。", () => SendSecurity(new { action = "firewall-delete", id }), "移除"), danger: true));

        var specRow = Columns("*,Auto", chips, actions);
        specRow.ColumnSpacing = 12;
        foreach (var c in specRow.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var body = new List<Control>();
        if (Text(r, "error") is { Length: > 0 } error) { var note = new Notice(); note.Show("Warn", error); body.Add(note); }
        body.Add(specRow);

        var iconFrame = new Border
        {
            Width = 34, Height = 34, CornerRadius = new CornerRadius(9),
            Child = new ProgramIconView(path) { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
        }.Res(Border.BackgroundProperty, allow ? "OkSoft" : "ErrorSoft");

        var head = Columns("Auto,*,Auto",
            iconFrame,
            WithMargin(Column(2, Label(TaskManagerView.VPNFileName(path), Scale.Body, FontWeight.SemiBold), Hint(path, "Muted", Scale.Caption)), new Thickness(12, 0)),
            trailing);
        foreach (var c in head.Children) c.VerticalAlignment = VerticalAlignment.Center;

        var content = Column(10, head);
        foreach (var b in body) content.Children.Add(b);
        return Card(content, new Thickness(16, 12));
    }
    static string USBKind(string value) => value switch { "keyboard" => "鍵盤", "mouse" => "滑鼠", "hid" => "HID 輸入裝置", "network" => "網路介面", "storage" => "儲存裝置", "hub" => "集線器", "audio" => "音訊", "camera" => "攝影機", "imaging" => "影像裝置", "media" => "媒體裝置", "composite" => "複合裝置", _ => "類型未知" };
}
