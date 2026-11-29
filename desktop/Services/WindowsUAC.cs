using System.Runtime.InteropServices;
using Avalonia.Controls;

namespace Suhang.Desktop;

internal static class WindowsUAC
{
    const uint MbIconExclamation = 0x00000030;
    const uint FlashwAll = 0x00000003;
    const uint FlashwTimerNoFg = 0x0000000C;
    const uint TokenQuery = 0x0008;
    const uint TokenDuplicate = 0x0002;
    const uint TokenAssignPrimary = 0x0001;
    const uint TokenAdjustDefault = 0x0080;
    const uint TokenAdjustSessionId = 0x0100;
    const int TokenElevationClass = 20;
    const uint ProcessQueryLimitedInformation = 0x1000;
    const int SecurityImpersonation = 2;
    const int TokenPrimary = 1;
    const uint SeeMaskNoCloseProcess = 0x00000040;
    const uint SeeMaskNoAsync = 0x00000100;
    const uint CreateNoWindow = 0x08000000;
    const uint StartfUseShowWindow = 0x00000001;
    const uint WaitObject0 = 0x00000000;
    const uint WaitTimeout = 0x00000102;

    public static void AlertPrompt(Window window)
    {
        if (!OperatingSystem.IsWindows()) return;
        try { MessageBeep(MbIconExclamation); } catch { }
        try { window.Activate(); } catch { }
        try
        {
            var hwnd = window.TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
            if (hwnd == IntPtr.Zero) return;
            SetForegroundWindow(hwnd);
            var flash = new FLASHWINFO
            {
                cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(),
                hwnd = hwnd,
                dwFlags = FlashwAll | FlashwTimerNoFg,
                uCount = 5,
                dwTimeout = 0
            };
            FlashWindowEx(ref flash);
        }
        catch { }
    }

    public static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows()) return false;
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out token)) return false;
            return GetTokenElevation(token, out var elevation) && elevation != 0;
        }
        catch { return false; }
        finally { if (token != IntPtr.Zero) CloseHandle(token); }
    }

    public static int RunElevatedVerify()
    {
        if (!OperatingSystem.IsWindows()) return 1;
        var target = Environment.GetEnvironmentVariable("USBLINK_LAUNCHER_EXE");
        if (string.IsNullOrWhiteSpace(target) || !File.Exists(target))
            target = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(target) || !File.Exists(target))
            return 1;

        var info = new SHELLEXECUTEINFO
        {
            cbSize = Marshal.SizeOf<SHELLEXECUTEINFO>(),
            fMask = SeeMaskNoCloseProcess | SeeMaskNoAsync,
            lpVerb = "runas",
            lpFile = target,
            lpParameters = "--ssh-uac-verify",
            lpDirectory = Path.GetDirectoryName(target),
            nShow = 0
        };
        try
        {
            if (!ShellExecuteExW(ref info) || info.hProcess == IntPtr.Zero) return 1;
            try
            {
                if (WaitForSingleObject(info.hProcess, 15000) != WaitObject0) return 1;
                return GetExitCodeProcess(info.hProcess, out var code) && code == 0 ? 0 : 1;
            }
            finally { CloseHandle(info.hProcess); }
        }
        catch { return 1; }
    }

    public static Task<bool> RequestConfirmationAsync(CancellationToken ct) => Task.Run(() =>
    {
        if (!OperatingSystem.IsWindows() || ct.IsCancellationRequested) return false;
        if (!IsElevated()) return RunElevatedVerify() == 0;

        var selfExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfExe) || !File.Exists(selfExe)) return false;

        IntPtr shellProc = IntPtr.Zero, shellToken = IntPtr.Zero, primaryToken = IntPtr.Zero;
        var pi = new PROCESS_INFORMATION();
        try
        {
            var shellWnd = GetShellWindow();
            if (shellWnd == IntPtr.Zero) return false;
            GetWindowThreadProcessId(shellWnd, out var shellPid);
            if (shellPid == 0) return false;

            shellProc = OpenProcess(ProcessQueryLimitedInformation, false, shellPid);
            if (shellProc == IntPtr.Zero) return false;
            if (!OpenProcessToken(shellProc, TokenDuplicate, out shellToken)) return false;
            const uint access = TokenQuery | TokenDuplicate | TokenAssignPrimary | TokenAdjustDefault | TokenAdjustSessionId;
            if (!DuplicateTokenEx(shellToken, access, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken)) return false;

            var si = new STARTUPINFOW
            {
                cb = Marshal.SizeOf<STARTUPINFOW>(),
                dwFlags = StartfUseShowWindow,
                wShowWindow = 0
            };
            if (!CreateProcessWithTokenW(primaryToken, 0, selfExe, $"\"{selfExe}\" --ssh-uac-trigger",
                CreateNoWindow, IntPtr.Zero, Path.GetDirectoryName(selfExe), ref si, out pi))
                return false;

            var deadline = Environment.TickCount64 + 60000;
            while (true)
            {
                if (ct.IsCancellationRequested)
                {
                    try { TerminateProcess(pi.hProcess, 1); } catch { }
                    return false;
                }
                var wait = WaitForSingleObject(pi.hProcess, 200);
                if (wait == WaitObject0)
                    return GetExitCodeProcess(pi.hProcess, out var code) && code == 0;
                if (wait != WaitTimeout || Environment.TickCount64 >= deadline)
                {
                    try { TerminateProcess(pi.hProcess, 1); } catch { }
                    return false;
                }
            }
        }
        catch { return false; }
        finally
        {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (shellToken != IntPtr.Zero) CloseHandle(shellToken);
            if (shellProc != IntPtr.Zero) CloseHandle(shellProc);
        }
    });

    [StructLayout(LayoutKind.Sequential)]
    struct FLASHWINFO
    {
        public uint cbSize;
        public IntPtr hwnd;
        public uint dwFlags;
        public uint uCount;
        public uint dwTimeout;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SHELLEXECUTEINFO
    {
        public int cbSize;
        public uint fMask;
        public IntPtr hwnd;
        public string? lpVerb;
        public string? lpFile;
        public string? lpParameters;
        public string? lpDirectory;
        public int nShow;
        public IntPtr hInstApp;
        public IntPtr lpIDList;
        public string? lpClass;
        public IntPtr hkeyClass;
        public uint dwHotKey;
        public IntPtr hIcon;
        public IntPtr hProcess;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFOW
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("user32.dll")]
    static extern bool MessageBeep(uint uType);

    [DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern bool FlashWindowEx(ref FLASHWINFO pwfi);

    [DllImport("user32.dll")]
    static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    static extern bool GetTokenElevation(IntPtr TokenHandle, int TokenInformationClass, out uint TokenInformation, uint TokenInformationLength, out uint ReturnLength);

    static bool GetTokenElevation(IntPtr token, out uint elevation) =>
        GetTokenElevation(token, TokenElevationClass, out elevation, sizeof(uint), out _);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessWithTokenW(IntPtr hToken, uint dwLogonFlags, string? lpApplicationName, string? lpCommandLine, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ShellExecuteExW(ref SHELLEXECUTEINFO lpExecInfo);
}
