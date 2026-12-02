$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$r=[Console]::In.ReadToEnd() | ConvertFrom-Json
$service=Get-CimInstance Win32_Service -Filter "Name='sshd'"
$exe=''
function Get-ApprovedSSHExecutable($service) {
    $exe=$service.PathName.Trim('"')
    $allowed=@((Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'),(Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'))
    if($exe -notin $allowed){throw '現有 sshd 使用自訂位置或啟動參數，請先手動檢查，USB Link 不會修改這套安裝。'}
    return $exe
}
function Test-SSHHostKeysPresent {
    $sshDir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    return @(Get-ChildItem -LiteralPath $sshDir -Filter 'ssh_host_*_key' -File -ErrorAction SilentlyContinue).Count -gt 0
}
function Invoke-Native($exe,[string[]]$extraArgs) {
    $prev=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try {
        $lines=@(& $exe @extraArgs 2>&1 | ForEach-Object { "$_" })
        return [pscustomobject]@{Code=$LASTEXITCODE;Lines=$lines}
    } finally {
        $ErrorActionPreference=$prev
    }
}
function Ensure-SSHHostKeys($exe) {
    if(Test-SSHHostKeysPresent){return}
    $keygen=Join-Path (Split-Path -Parent $exe) 'ssh-keygen.exe'
    if(!(Test-Path -LiteralPath $keygen -PathType Leaf)){throw '找不到對應的 ssh-keygen.exe，無法初始化 OpenSSH 主機金鑰。'}
    $sshDir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    if(!(Test-Path -LiteralPath $sshDir -PathType Container)){New-Item -ItemType Directory -Path $sshDir -Force | Out-Null}
    $res=Invoke-Native $keygen @('-A')
    if($res.Code -ne 0 -or !(Test-SSHHostKeysPresent)){throw '無法初始化 OpenSSH 主機金鑰。'}
}
function Invoke-SSHDReadonlyConfig($exe,[string[]]$extraArgs) {
    if(Test-SSHHostKeysPresent){
        return Invoke-Native $exe $extraArgs
    }
    $keygen=Join-Path (Split-Path -Parent $exe) 'ssh-keygen.exe'
    if(!(Test-Path -LiteralPath $keygen -PathType Leaf)){
        return Invoke-Native $exe $extraArgs
    }
    $tmpDir=Join-Path ([IO.Path]::GetTempPath()) ('usblink-sshd-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $proc=$null
    try {
        $tmpKey=Join-Path $tmpDir 'ssh_host_ed25519_key'
        $psi=[Diagnostics.ProcessStartInfo]::new($keygen,('-q -t ed25519 -N "" -f "{0}"' -f $tmpKey))
        $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
        $proc=[Diagnostics.Process]::Start($psi)
        $outTask=$proc.StandardOutput.ReadToEndAsync()
        $errTask=$proc.StandardError.ReadToEndAsync()
        if(!$proc.WaitForExit(10000)){
            try{$proc.Kill()}catch{}
        } else {
            $proc.WaitForExit()
            [void]$outTask.Wait(1000)
            [void]$errTask.Wait(1000)
        }
        if(!(Test-Path -LiteralPath $tmpKey -PathType Leaf)){
            return Invoke-Native $exe $extraArgs
        }
        return Invoke-Native $exe (@('-h',$tmpKey)+$extraArgs)
    } finally {
        if($proc){try{$proc.Dispose()}catch{}}
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if($service){$exe=Get-ApprovedSSHExecutable $service}
if($r.action -eq 'start'){
    if(!$service){throw '尚未安裝 OpenSSH Server。'}
    Ensure-SSHHostKeys $exe
    $check=Invoke-Native $exe @('-t')
    if($check.Code -ne 0){throw 'OpenSSH 設定檢查失敗，服務未啟動。'}
    Start-Service sshd
} elseif($r.action -eq 'stop'){
    if(!$service){throw '尚未安裝 OpenSSH Server。'}
    Stop-Service sshd
} elseif($r.action -eq 'automatic' -or $r.action -eq 'manual'){
    if(!$service){throw '尚未安裝 OpenSSH Server。'}
    $mode=if($r.action -eq 'automatic'){'Automatic'}else{'Manual'}
    Set-Service sshd -StartupType $mode
} elseif($r.action -eq 'install-online'){
    if($service){throw '已存在 SSH 服務，不會混裝另一套 OpenSSH。'}
    $result=Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    if($result.RestartNeeded){throw 'OpenSSH 安裝需要重新啟動 Windows；重啟後請重新整理。'}
}
if($r.action -ne 'refresh'){
    $service=Get-CimInstance Win32_Service -Filter "Name='sshd'"
    if($r.action -eq 'install-online' -and !$service){throw 'Windows 安裝程序已結束，但未找到 SSH 服務。請檢查 Windows 可選功能。'}
}
$accounts=@(Get-LocalUser | Where-Object Enabled | Sort-Object Name | ForEach-Object {
    [ordered]@{sid=$_.SID.Value;name=$_.Name}
})
$out=[ordered]@{installed=[bool]$service;state='NotInstalled';start_mode='';executable='';accounts=$accounts;sid='';username='';path='';shared=$false;listen_addresses=@();password_auth=$null}
function Add-SSHNetworkStatus($config) {
    $out.listen_addresses=@(foreach($line in $config){
        if("$line" -match '^listenaddress (.+)$'){$Matches[1].Trim()}
    })
    $password=@($config | Where-Object {"$_" -match '^passwordauthentication (yes|no)$'})
    if($password.Count -eq 1){$out.password_auth=("$($password[0])" -eq 'passwordauthentication yes')}
}
if($service){
    $out.state=$service.State;$out.start_mode=$service.StartMode
    $exe=Get-ApprovedSSHExecutable $service
    $out.executable=$exe
    if(!$r.sid){
        $globalCheck=Invoke-SSHDReadonlyConfig $exe @('-T')
        if($globalCheck.Code -eq 0){Add-SSHNetworkStatus $globalCheck.Lines}
    }
}
if($r.sid){
    $user=Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]$r.sid)
    if(!$user.Enabled){throw '這個 Windows 帳戶已停用。'}
    $out.sid=$user.SID.Value;$out.username=$user.Name
    if($user.Name -match '[,=\r\n]'){throw '此帳戶名稱含不支援的字元，請手動管理公鑰。'}
    if(!$service){throw '請先安裝 OpenSSH Server，再管理公鑰。'}
    $exe=Get-ApprovedSSHExecutable $service
    # Resolve using sshd itself so the default administrator Match block is
    # respected. Refuse custom paths instead of writing an ineffective file.
    $userCheck=Invoke-SSHDReadonlyConfig $exe @('-T','-C',('user='+$user.Name.ToLowerInvariant()+',host=localhost,addr=10.6.9.2,laddr=10.6.9.1,lport=22'))
    if($userCheck.Code -ne 0){throw '無法讀取 OpenSSH 的有效設定，請先檢查 sshd_config 與主機金鑰。'}
    Add-SSHNetworkStatus $userCheck.Lines
    $entry=@($userCheck.Lines | Where-Object {"$_" -match '^authorizedkeysfile '})
    if($entry.Count -ne 1){throw '無法確認 OpenSSH 公鑰檔案位置。'}
    $relative=("$($entry[0])".Substring(19)).Trim().Replace('\','/')
    $shared=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh\administrators_authorized_keys'
    if($relative -ieq '__PROGRAMDATA__/ssh/administrators_authorized_keys' -or $relative -ieq $shared.Replace('\','/')){
        $out.path=$shared;$out.shared=$true
    } elseif($relative -eq '.ssh/authorized_keys'){
        $profile=Get-ItemPropertyValue -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$user.SID.Value) -Name ProfileImagePath
        $profile=[Environment]::ExpandEnvironmentVariables($profile)
        if(![IO.Path]::IsPathRooted($profile) -or !(Test-Path -LiteralPath $profile -PathType Container)){throw '此帳戶尚無本機使用者資料夾，請先登入 Windows 一次。'}
        $out.path=Join-Path $profile '.ssh\authorized_keys'
    }else{throw '此帳戶使用自訂或多個公鑰檔案，請手動管理，避免寫入錯誤位置。'}
}
$out | ConvertTo-Json -Depth 5 -Compress
