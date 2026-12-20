// CI starts only the contract batch for the local account created by run-windows-unprivileged.ps1.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class WindowsContract : IDisposable
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved;
        public string Desktop;
        public IntPtr Title;
        public int X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public short ShowWindow, ReservedLength;
        public IntPtr ReservedBytes, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool inside);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUserW(string name, string domain, string password,
        int logonType, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(SafeAccessTokenHandle token, string application,
        StringBuilder command, IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles,
        int flags, byte[] environment, string directory, ref StartupInfo startup, out ProcessInfo child);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, int milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out int code);

    private readonly SafeProcessHandle process;
    public int Id { get; }

    private WindowsContract(ProcessInfo child)
    {
        using var thread = new SafeWaitHandle(child.Thread, true);
        process = new SafeProcessHandle(child.Process, true);
        Id = child.ProcessId;
    }

    private static Exception LastError(string operation)
    {
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        return new InvalidOperationException(operation + " failed (" + error.NativeErrorCode + "): " + error.Message, error);
    }

    public static void RequireRunner()
    {
        using var current = WindowsIdentity.GetCurrent();
        if (Environment.GetEnvironmentVariable("CI") != "true" || !current.IsSystem)
            throw new InvalidOperationException("expected the SYSTEM CI test task");
        // The current-process pseudo-handle is valid for IsProcessInJob.
        if (!IsProcessInJob(new IntPtr(-1), IntPtr.Zero, out bool inside))
            throw LastError(nameof(IsProcessInJob));
        if (inside)
            throw new InvalidOperationException("the Windows contract task must run outside a Job");
    }

    public static WindowsContract Start(string suffix, string password)
    {
        RequireRunner();
        if (!Regex.IsMatch(suffix, @"\A[0-9a-f]{6}\z"))
            throw new ArgumentException("invalid contract suffix");
        string user = "mcsmk" + suffix;
        string stage = @"C:\mcu-" + suffix;
        string cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var command = new StringBuilder("\"" + cmd + "\" /d /c " + stage + @"\run.cmd");

        // run.cmd sets HOME, USERPROFILE, LOCALAPPDATA, PATH, TEMP and TMP before launching the tests.
        var variables = new List<string> {
            "APPDATA=" + stage + @"\home",
            "USERDOMAIN=" + Environment.MachineName,
            "USERNAME=" + user
        };
        foreach (string key in new[] { "SystemRoot", "SystemDrive", "windir", "ComSpec", "COMPUTERNAME",
                    "PATHEXT", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
                    "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "PUBLIC" })
        {
            string value = Environment.GetEnvironmentVariable(key);
            if (!string.IsNullOrEmpty(value)) variables.Add(key + "=" + value);
        }
        variables.Sort(StringComparer.OrdinalIgnoreCase);
        byte[] environment = Encoding.Unicode.GetBytes(string.Join("\0", variables) + "\0\0");

        const int LOGON32_LOGON_INTERACTIVE = 2, LOGON32_PROVIDER_DEFAULT = 0;
        const int CREATE_UNICODE_ENVIRONMENT = 0x400, CREATE_NO_WINDOW = 0x08000000;
        // An empty desktop lets Windows assign the account its own noninteractive window station.
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = "" };
        if (!LogonUserW(user, ".", password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, out var token))
            throw LastError(nameof(LogonUserW));
        using (token)
        {
            if (!CreateProcessAsUserW(token, cmd, command, IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, environment, stage, ref startup, out var child))
                throw LastError(nameof(CreateProcessAsUserW));
            return new WindowsContract(child);
        }
    }

    public bool WaitForExit(int milliseconds)
    {
        const uint WAIT_TIMEOUT = 258;
        uint result = WaitForSingleObject(process, milliseconds);
        if (result == WAIT_TIMEOUT) return false;
        if (result != 0) throw LastError(nameof(WaitForSingleObject));
        return true;
    }

    public int ExitCode
    {
        get
        {
            if (!GetExitCodeProcess(process, out int code))
                throw LastError(nameof(GetExitCodeProcess));
            return code;
        }
    }

    public void Dispose() => process.Dispose();
}
