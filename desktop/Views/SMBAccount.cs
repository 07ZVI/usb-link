using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
namespace Suhang.Desktop;
public sealed partial class Dashboard
{
    const string SMBServerAddress = "smb://10.6.9.1/";
    PageHost? smbAccountWindow;
    TextBox smbAccountName = null!, smbPassword = null!, smbNewPassword = null!, smbConfirmPassword = null!;
    Notice smbAccountProblem = null!;
    TextBlock smbAccountStatus = null!, smbPasswordHint = null!;
    CheckBox smbShowNewPassword = null!;
    Button smbCreate = null!, smbRefresh = null!;
    DispatcherTimer? smbAccountTimer;
    Control smbPasswordEditor = null!, smbConfirmationRow = null!;
    readonly List<Control> smbAccountActions = new();
    bool smbAccountExists, smbAccountLoaded, smbAccountBusy, smbNameEdited, smbSettingPassword;
    string smbSavedAccountName = "", smbSavedPassword = "", smbLoginUsername = "", smbPendingID = "", smbPendingAction = "", smbPasswordPurpose = "";
    bool SMBPasswordChanged => smbPassword.Text is { Length: > 0 } text && text != smbSavedPassword;
    void OpenSMBManager()
    {
        if (smbAccountWindow != null) { smbAccountWindow.Activate(); RequestSMBAccount("native-smb-account-read"); RequestShareFolders("share-folders-refresh"); return; }
        smbAccountWindow = NewPage("share", "SMB 共享", 600, 480, keepAlive: true);
        shareFoldersWindow = smbAccountWindow;
        var account = BuildSMBAccountPanel(); var guest = BuildSMBGuestPanel(); var folders = BuildShareFoldersPanel(); var repair = BuildSMBRepairPanel();
        // Address banner across the top; the folders are the page's main column, account and guest a side column.
        var side = Column(Scale.Gutter, account, guest, repair);
        folders.VerticalAlignment = VerticalAlignment.Top; side.VerticalAlignment = VerticalAlignment.Top;
        var columns = new Grid { ColumnSpacing = Scale.Gutter, RowSpacing = Scale.Gutter };
        columns.Children.Add(folders); columns.Children.Add(side);
        void Arrange(double width)
        {
            var wide = width >= 820;
            columns.ColumnDefinitions = new ColumnDefinitions(wide ? "*,340" : "*");
            columns.RowDefinitions = new RowDefinitions(wide ? "Auto" : "Auto,Auto");
            Grid.SetColumn(side, wide ? 1 : 0); Grid.SetRow(side, wide ? 0 : 1);
        }
        var contentStack = Column(Scale.Gutter, BuildSMBAddressCard(), columns);
        contentStack.Margin = new Thickness(0, 0, 0, Scale.Medium);
        var scroll = new ScrollViewer { Content = contentStack, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
        Arrange(0); scroll.SizeChanged += (_, e) => { if (Math.Abs(e.NewSize.Width - e.PreviousSize.Width) > .5) Arrange(e.NewSize.Width); };
        smbAccountWindow.Content = AppWindow.Page(AppWindow.Header("SMB 共享", "讓 Mac 與 iPad 透過 USB 專線高速讀寫這台電腦上的資料夾。", smbRefresh), scroll);
        smbAccountWindow.Closed += (_, _) => {
            smbAccountTimer?.Stop(); smbAccountTimer = null; smbPendingID = smbPendingAction = smbPasswordPurpose = ""; smbAccountBusy = false;
            ClearNewSMBPassword(); smbAccountWindow!.Content = null; Detach(shareToggle); Detach(shareStatus); smbAccountWindow = null; smbAccountActions.Clear();
            shareFolderTimer?.Stop(); sharePendingID = ""; shareBusy = false; shareFoldersWindow = null;
            shareRefreshQueued = false; shareAccessDrafts.Clear();
            CloseSMBMaintenance(smbGuestState); CloseSMBMaintenance(smbRepairState);
        };
        smbAccountWindow.Show(this); UpdateSMBControls(); RequestSMBAccount("native-smb-account-read"); RequestShareFolders("share-folders-refresh");
    }
    /// The one address every device connects to; the steps below only decide what it shows.
    Control BuildSMBAddressCard()
    {
        var address = Label(ShareUrl, Scale.Title1, FontWeight.Bold);
        address.FontFamily = new FontFamily(Palette.MonoStack);
        address.LetterSpacing = -.4;
        var addressBadge = new Border
        {
            CornerRadius = new CornerRadius(Scale.ControlRadius), Padding = new Thickness(8, 2), HorizontalAlignment = HorizontalAlignment.Left,
            Cursor = new Cursor(StandardCursorType.Hand), Background = Brushes.Transparent,
            Child = Row(8, address, Icons.Make(Icons.Copy, 14, "Subtle"))
        };
        addressBadge.PointerEntered += (_, _) => addressBadge.Res(Border.BackgroundProperty, "HoverTint");
        addressBadge.PointerExited += (_, _) => addressBadge.Background = Brushes.Transparent;
        addressBadge.PointerPressed += (_, e) => { if (e.GetCurrentPoint(addressBadge).Properties.IsLeftButtonPressed) { Copy(ShareUrl, "共享地址"); e.Handled = true; } };
        ToolTip.SetTip(addressBadge, "點擊複製共享伺服器位址");

        Control Step(string icon, string device, string how) => new Border
        {
            CornerRadius = new CornerRadius(Scale.PillRadius), Padding = new Thickness(Scale.Small + 2, 3), BorderThickness = new Thickness(1),
            Child = Row(Scale.Snug, Icons.Make(icon, 13, "Accent"), Label(device, Scale.Callout, FontWeight.SemiBold), Label(how, Scale.Callout, key: "Muted")),
        }.Res(Border.BackgroundProperty, "Field").Res(Border.BorderBrushProperty, "Stroke");
        var steps = Row(Scale.Small, Step(Icons.Laptop, "Mac", "Finder ⌘K"), Step(Icons.Tablet, "iPad", "檔案 › 連接伺服器"));
        var text = Column(Scale.Tight, Label("USB 專線共享位址", Scale.Callout, FontWeight.Medium, "Muted"), addressBadge, WithMargin(steps, new Thickness(0, Scale.Tight, 0, 0)));
        ToolTip.SetTip(text, "在 Mac 的 Finder 或 iPad 的「檔案」連線到這個位址，再以專用帳戶登入；也可讓訪客免密碼連線。");
        var copy = Action("複製位址", () => Copy(ShareUrl, "共享地址"), Icons.Copy, primary: true);
        // The on/off switch moved here from the overview: the banner states whether sharing runs and where to dial.
        Detach(shareToggle); Detach(shareStatus);
        var power = SubCard(Row(Scale.Small, Column(2, Label("共享總開關", Scale.Caption, FontWeight.SemiBold), shareStatus), shareToggle), new Thickness(12, 6));
        shareStatus.HorizontalAlignment = HorizontalAlignment.Left;
        var actions = Row(Scale.Medium, power, copy);
        var row = Columns("Auto,*,Auto", IconTile.Solid(Icons.Folder, "TileTeal", 44), text, actions);
        row.ColumnSpacing = Scale.Regular; foreach (var c in row.Children) c.VerticalAlignment = VerticalAlignment.Center;
        return Card(row, new Thickness(Scale.Large, Scale.Regular));
    }
    static void Detach(Control c) { if (c.Parent is Panel panel) panel.Children.Remove(c); else if (c.Parent is Decorator d) d.Child = null; }
    Control BuildSMBAccountPanel()
    {
        smbAccountExists = smbAccountLoaded = smbAccountBusy = smbNameEdited = false;
        smbSavedAccountName = smbSavedPassword = smbLoginUsername = smbPendingID = smbPendingAction = smbPasswordPurpose = ""; smbAccountActions.Clear();
        smbAccountName = new TextBox { Text = "USBLink", MaxLength = 20, Watermark = "使用者名稱" };
        smbPassword = new TextBox { PasswordChar = '●', MaxLength = 256 }; smbNewPassword = smbPassword;
        smbConfirmPassword = new TextBox { PasswordChar = '●', MaxLength = 256, Watermark = "再次輸入密碼" };
        TextCopyMenu(smbAccountName); TextCopyMenu(smbPassword); TextCopyMenu(smbConfirmPassword);
        smbShowNewPassword = new CheckBox { Content = "顯示密碼" };
        smbAccountStatus = Label("正在讀取帳戶狀態…", Scale.Secondary, key: "Muted"); smbAccountProblem = new Notice(); smbPasswordHint = Hint("");
        smbAccountName.TextChanged += (_, _) => { if (smbAccountLoaded) smbNameEdited = smbAccountName.Text != smbSavedAccountName; UpdateSMBControls(); };
        smbPassword.TextChanged += (_, _) => { if (!smbSettingPassword) UpdateSMBControls(); };
        smbConfirmPassword.TextChanged += (_, _) => UpdateSMBControls();
        smbShowNewPassword.IsCheckedChanged += (_, _) => {
            var show = smbShowNewPassword.IsChecked == true;
            smbPassword.PasswordChar = smbConfirmPassword.PasswordChar = show ? '\0' : '●';
            if (show && smbAccountExists && string.IsNullOrEmpty(smbPassword.Text) && !smbAccountBusy) RequestSMBAccount("native-smb-account-read", purpose: "view");
        };
        Button AccountAction(string text, Action click, string? icon = null, bool primary = false) { var b = Action(text, click, icon, primary: primary); smbAccountActions.Add(b); return b; }
        smbRefresh = AccountAction("重新整理", () => { RequestSMBAccount("native-smb-account-read"); RequestShareFolders("share-folders-refresh"); }, Icons.Retry);
        var generate = AccountAction("生成密碼", () => { var password = "Usb!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant(); smbPassword.Text = smbConfirmPassword.Text = password; });
        smbCreate = AccountAction("保存帳戶", SaveSMBAccountForm, primary: true);
        smbConfirmationRow = Field("確認新密碼", smbConfirmPassword);
        var copyPwd = AccountAction("複製密碼", () =>
        {
            if (!string.IsNullOrEmpty(smbPassword.Text)) Copy(smbPassword.Text, "SMB 密碼", showValue: false);
            else SetNotice("請先勾選「顯示密碼」或輸入新密碼後再複製。");
        });
        var names = Column(12, Field("使用者名稱", smbAccountName), Field("密碼", smbPassword));
        smbPasswordEditor = Column(12, names, smbConfirmationRow, Row(8, smbShowNewPassword, generate, copyPwd), smbPasswordHint);
        smbAccountActions.AddRange(new Control[] { smbAccountName, smbPassword, smbConfirmPassword, smbShowNewPassword });
        var save = Column(8, smbAccountProblem, smbCreate); smbCreate.HorizontalAlignment = HorizontalAlignment.Right;
        return Section.Make("帳戶與密碼", "Mac 與 iPad 以這個專用帳戶登入。名稱與密碼會一起保存。", Column(12, smbPasswordEditor, save), status: smbAccountStatus);
    }
    static void TextCopyMenu(TextBox box)
    {
        var copy = new MenuItem { Header = "複製" }; var select = new MenuItem { Header = "全選" };
        copy.Click += (_, _) => box.Copy(); select.Click += (_, _) => box.SelectAll();
        var menu = new ContextMenu { ItemsSource = new[] { copy, select } };
        menu.Opened += (_, _) => copy.IsEnabled = box.CanCopy;
        box.ContextMenu = menu;
    }
    static bool ValidSMBName(string text) => text.Length is > 0 and <= 20 && text.Trim() == text && !text.EndsWith('.') && text.IndexOfAny("\"/\\[]:;|=,+*?<>@".ToCharArray()) < 0 && !text.Any(char.IsControl);
    static bool ValidSMBPassword(string text) => text.Length <= 256 && text.EnumerateRunes().Count() >= 8 && !text.Contains('\0');
    void UpdateSMBControls()
    {
        if (smbAccountName == null) return;
        foreach (var c in smbAccountActions) c.IsEnabled = smbAccountLoaded && !smbAccountBusy;
        smbRefresh.IsEnabled = !smbAccountBusy;
        smbPasswordEditor.IsVisible = smbAccountLoaded;
        smbConfirmationRow.IsVisible = !smbAccountExists || SMBPasswordChanged;
        smbPassword.Watermark = smbAccountExists ? "已保存 · 留空保留，勾選顯示可查看" : "至少 8 個字元";
        smbCreate.Content = Label(smbAccountExists ? "保存帳戶" : "建立並保存", 13, FontWeight.SemiBold, "PrimaryInk");
        var password = smbPassword.Text ?? ""; var confirmation = smbConfirmPassword.Text ?? "";
        var passwordValid = smbAccountExists && !SMBPasswordChanged || ValidSMBPassword(password) && password == confirmation;
        smbCreate.IsEnabled = smbAccountLoaded && !smbAccountBusy && ValidSMBName(smbAccountName.Text ?? "") && passwordValid && (!smbAccountExists || smbAccountName.Text != smbSavedAccountName || SMBPasswordChanged);
        smbPasswordHint.Text = !ValidSMBName(smbAccountName.Text ?? "") ? "名稱需為 1–20 個字元，不能包含網域、路徑或 Windows 禁用符號。" : SMBPasswordChanged && confirmation != "" && password != confirmation ? "兩次密碼不一致。" : SMBPasswordChanged && password != "" && !ValidSMBPassword(password) ? "密碼至少 8 個字元。" : smbAccountExists ? "修改後，請在 Mac 與 iPad 更新登入資訊；iPad 切換帳戶前請先在「檔案」彈出此伺服器。" : "首次使用請保存帳戶，並開啟上方的共享開關，再從 Mac 或 iPad 登入。";
    }
    void HideSMBPassword() { smbShowNewPassword.IsChecked = false; smbPassword.PasswordChar = smbConfirmPassword.PasswordChar = '●'; }
    void ClearNewSMBPassword() { smbSavedPassword = ""; smbSettingPassword = true; smbPassword.Text = ""; smbSettingPassword = false; smbConfirmPassword.Text = ""; HideSMBPassword(); }
    void RequestSMBAccount(string action, string? password = null, string? username = null, string purpose = "")
    {
        if (smbAccountWindow == null || smbAccountBusy || preview) return;
        smbPendingID = Guid.NewGuid().ToString("N"); smbPendingAction = action; smbPasswordPurpose = purpose; smbAccountBusy = true;
        if (purpose == "") HideSMBPassword();
        if (!smbAccountLoaded) smbAccountProblem.Show("Busy", action == "native-smb-account-read" ? "正在讀取帳戶…" : "正在保存 Windows 設定…");
        UpdateSMBControls();
        smbAccountTimer?.Stop(); var id = smbPendingID; var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) }; smbAccountTimer = timer;
        timer.Tick += (_, _) => { timer.Stop(); if (smbPendingID == id) FailSMBAccountRequest("等待 Windows 回覆逾時。請重新整理核對狀態；不要重複保存。", action); }; timer.Start();
        ShareRequest(new { action, id, password, username, remember = purpose != "" });
    }
    void FailSMBAccountRequest(string problem, string action)
    {
        smbAccountTimer?.Stop(); smbPendingID = smbPendingAction = smbPasswordPurpose = ""; smbAccountBusy = false; smbAccountLoaded = false; HideSMBPassword();
        smbAccountStatus.Text = action == "native-smb-account-read" ? "帳戶狀態無法讀取" : "保存結果尚未確認";
        smbAccountProblem.Show("Warn", problem + (action == "native-smb-account-read" ? "" : "\n輸入內容已保留。")); UpdateSMBControls();
        SynchronizeSMBGuest(false, smbGuestEnabled);
    }
    void SaveSMBAccountForm() { if (smbCreate.IsEnabled) RequestSMBAccount("native-smb-account-save", SMBPasswordChanged ? smbPassword.Text ?? "" : "", smbAccountName.Text); }
    void UpdateSMBAccount(JsonElement value)
    {
        if (TryUpdateSMBMaintenance(value) || smbAccountWindow == null) return;
        var id = Text(value, "request_id"); if (!preview && id == "") return; var action = Text(value, "action"); var matched = id != "" && id == smbPendingID && action == smbPendingAction;
        if (smbPendingID != "" && !matched || id != "" && !matched) return;
        if (!value.TryGetProperty("account", out var account)) { if (matched) FailSMBAccountRequest(Text(value, "problem") is { Length: > 0 } error ? error : "Windows 回覆不完整。", action); return; }
        smbAccountTimer?.Stop(); var purpose = matched && action == "native-smb-account-read" ? smbPasswordPurpose : "";
        var preserveName = smbSavedAccountName != "" && smbAccountName.Text != smbSavedAccountName || smbNameEdited && !smbAccountLoaded;
        var preservePassword = SMBPasswordChanged;
        smbPendingID = smbPendingAction = smbPasswordPurpose = ""; smbAccountBusy = false;
        var problem = Text(value, "problem"); if (Text(account, "problem") != "") problem += (problem == "" ? "" : "\n") + Text(account, "problem");
        smbAccountExists = account.TryGetProperty("exists", out var exists) && exists.ValueKind == JsonValueKind.True; smbAccountLoaded = smbAccountExists || problem == "";
        var nameSaved = matched && value.TryGetProperty("name_saved", out var ns) && ns.ValueKind == JsonValueKind.True;
        var passwordSaved = matched && value.TryGetProperty("password_saved", out var ps) && ps.ValueKind == JsonValueKind.True;
        smbSavedAccountName = smbAccountExists ? Text(account, "local_name") : ""; smbLoginUsername = Text(account, "username");
        if (smbAccountExists && (!preserveName || nameSaved)) smbAccountName.Text = smbSavedAccountName;
        else if (!smbAccountExists && !smbNameEdited && Text(account, "local_name") != "") smbAccountName.Text = Text(account, "local_name");
        var guestKnown = value.TryGetProperty("guest", out var guest) && guest.ValueKind is JsonValueKind.True or JsonValueKind.False;
        smbGuestEnabled = guestKnown && guest.ValueKind == JsonValueKind.True;
        SynchronizeSMBGuest(guestKnown, smbGuestEnabled);
        var password = Text(account, "password");
        if (purpose == "view" && !preservePassword) {
            if (password == "" && problem == "") problem = "已保存的密碼無法讀取，請設定新密碼。";
            smbSavedPassword = password; smbSettingPassword = true; smbPassword.Text = password; smbSettingPassword = false;
            smbShowNewPassword.IsChecked = password != ""; smbPassword.PasswordChar = password != "" ? '\0' : '●';
        }
        if (passwordSaved) ClearNewSMBPassword();
        smbAccountStatus.Text = problem != "" ? (smbAccountExists ? "帳戶已建立 · 需要處理" : "帳戶狀態無法確認") : smbAccountExists ? "專用帳戶已建立" : "尚未建立專用帳戶";
        smbAccountStatus.Res(TextBlock.ForegroundProperty, problem != "" ? "Warn" : smbAccountExists ? "Ok" : "Muted");
        if (problem != "") smbAccountProblem.Show("Warn", problem); else if (nameSaved || passwordSaved) smbAccountProblem.Show("Ok", "帳戶已保存。"); else smbAccountProblem.Hide();
        UpdateSMBControls();
        if (matched) ShareRequest(new { action = "smb-ui-result-ack", id, decision = "smb-account" });
        if (Program.SMBWireSmoke && matched) ContinueSMBWireSmoke();
    }
}
