using System.Text.Json;
using Avalonia.Controls;
using Avalonia.VisualTree;

namespace Suhang.Desktop;

public sealed partial class Dashboard
{
    void SeedOpenSSHPreview()
    {
        using var sample = JsonDocument.Parse("""
        {"status":{"installed":true,"state":"Running","start_mode":"Auto","listen_addresses":["[::]:22","0.0.0.0:22"],"password_auth":false,"usb_only_configured":true,"usb_only_locked":true,"usb_mac_permit":false,"accounts":[{"sid":"S-1-5-21-1-2-3-1001","name":"USBWorker"}],"sid":"S-1-5-21-1-2-3-1001","username":"USBWorker","shared":false,"path":"C:\\Users\\USBWorker\\.ssh\\authorized_keys","keys":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"ssh-ed25519","comment":"MacBook · 工作公鑰","fingerprint":"SHA256:l6w0Jq9EXAMPLE4fZKRSX4goA2r2KqU8rBYg0H0eZ5iU","restricted":true}]}}
        """);
        UpdateOpenSSH(sample.RootElement);
    }

    void RunOpenSSHSmoke()
    {
        OpenSecurity(OpenSSHTab); SeedOpenSSHPreview();
        if (!sshLoaded || sshAccounts.ItemCount != 1 || !sshState.Text!.Contains("執行中") || sshKeys.Children.Count != 2)
            throw new InvalidOperationException("OpenSSH account/service/key state did not render");
        if (!sshNetwork.Text!.Contains("0.0.0.0:22") || !sshNetwork.Text.Contains("關閉") ||
            !sshLockStatus.Label.Text!.Contains("等候 USB Mac") || !sshLockToggle.IsEnabled || sshLockToggle.IsChecked != true)
            throw new InvalidOperationException("OpenSSH listener, password and WFP readback state did not render");
        sshInput.Text = "ssh-ed25519 example";
        SSHControls();
        if (!sshImport.IsEnabled) throw new InvalidOperationException("OpenSSH import editor is disabled");
        sshPendingID = new string('b', 32); sshPendingAction = "openssh-import"; sshBusy = true;
        using var stale = JsonDocument.Parse("""{"action":"openssh-import","request_id":"cccccccccccccccccccccccccccccccc","problem":"stale"}""");
        {
            UpdateOpenSSH(stale.RootElement);
            if (!sshBusy || sshInput.Text != "ssh-ed25519 example") throw new InvalidOperationException("stale SSH reply changed pending state");
            using var failure = JsonDocument.Parse("""{"action":"openssh-import","request_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","problem":"Example import failure"}""");
            UpdateOpenSSH(failure.RootElement);
            if (sshBusy || sshLoaded || !sshRefresh.IsEnabled || sshInput.Text != "ssh-ed25519 example") throw new InvalidOperationException("SSH failure lost input or enabled stale mutations");
        }
        SeedOpenSSHPreview();
        var remove = sshKeys.GetVisualDescendants().OfType<Button>().First();
        remove.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        if (securityWindow!.OwnedWindows.Count != 1) throw new InvalidOperationException("SSH delete confirmation missing");
        securityWindow.OwnedWindows.Single().Close();
        securityWindow.Close();
        if (sshBusy || sshLoaded || sshPendingID != "" || sshInput.Text != "") throw new InvalidOperationException("SSH close did not clear editor/wait state");
        OpenSecurity(OpenSSHTab); SeedOpenSSHPreview(); securityWindow!.Close();
        using var sshReq = JsonDocument.Parse(JsonSerializer.Serialize(new {
            @event = "ssh-connection-request",
            request = new {
                request_id = "{11111111-1111-1111-1111-111111111111}",
                remote = "10.6.9.2:51234",
                local = "10.6.9.1:22",
                expires_at = DateTimeOffset.UtcNow.AddSeconds(25).ToString("O")
            }
        }));
        ShowSSHRequest(sshReq.RootElement);
        if (sshPrompt == null) throw new InvalidOperationException("SSH connection prompt did not open");
        ShowSSHRequest(sshReq.RootElement);
        if (sshRequests.Count != 0) throw new InvalidOperationException("duplicate SSH connection prompt queued");
        sshPrompt.Close();
        if (sshPrompt != null) throw new InvalidOperationException("SSH connection prompt did not close");
        Console.WriteLine("OPENSSH_UI_SMOKE_OK");
    }
}
