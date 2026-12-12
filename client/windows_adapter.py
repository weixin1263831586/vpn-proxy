"""Windows user lifecycle adapter. All policy operations stay in the shared runtime."""
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess


# Retain this handle for the process lifetime. Closing the last job handle on
# supervisor exit (including TerminateProcess) terminates every owned child.
_job = None


def own_process_tree():
    global _job
    if _job is not None:
        return
    if os.name != "nt":
        raise ValueError("Windows Job Objects require Windows")

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in
                    ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel.SetInformationJobObject.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
    if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        error = ctypes.get_last_error()
        kernel.CloseHandle(job)
        raise ctypes.WinError(error)
    if not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess()):
        error = ctypes.get_last_error()
        kernel.CloseHandle(job)
        raise ctypes.WinError(error)
    _job = job


# Arguments travel as JSON through an environment variable, never interpolated
# as PowerShell source. Register only an interactive, limited current-user task.
TASK_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$p = $env:RK_VPN_TASK_INPUT | ConvertFrom-Json
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$name = "RK-VPN-Mihomo-$sid"
$task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if ($task) {
    $actions = @($task.Actions)
    $principal = $task.Principal.UserId
    if ($principal -ne $sid) {
        try { $principal = ([Security.Principal.NTAccount]$principal).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { throw 'Cannot verify scheduled task owner' }
    }
    if ($task.Description -cne 'RK VPN managed user runtime v1' -or
        $principal -ne $sid -or $actions.Count -ne 1 -or
        $actions[0].Execute -ine $p.executable -or
        $actions[0].Arguments -cne $p.arguments -or
        $task.Principal.RunLevel -ne 'Limited') {
        throw 'Refusing to modify unrelated or differently configured task'
    }
}
switch ($p.action) {
    'service-install' {
        if (-not $task) {
            $act = New-ScheduledTaskAction -Execute $p.executable -Argument $p.arguments -WorkingDirectory $p.root
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User $sid
            $principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
            $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $act -Trigger $trigger -Principal $principal -Settings $settings -Description 'RK VPN managed user runtime v1' | Out-Null
        }
        Enable-ScheduledTask -TaskName $name -TaskPath '\' | Out-Null
        Start-ScheduledTask -TaskName $name -TaskPath '\'
    }
    'service-start' {
        if (-not $task) { throw 'Install the managed task first' }
        Start-ScheduledTask -TaskName $name -TaskPath '\'
    }
    'service-stop' {
        if (-not $task) { throw 'Install the managed task first' }
        Stop-ScheduledTask -TaskName $name -TaskPath '\'
    }
    'service-restart' {
        if (-not $task) { throw 'Install the managed task first' }
        Stop-ScheduledTask -TaskName $name -TaskPath '\'
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        while ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -eq 'Running') {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Task stop was not confirmed' }
            Start-Sleep -Milliseconds 200
        }
        Start-ScheduledTask -TaskName $name -TaskPath '\'
    }
    'service-uninstall' {
        if ($task) {
            Disable-ScheduledTask -TaskName $name -TaskPath '\' | Out-Null
            Stop-ScheduledTask -TaskName $name -TaskPath '\'
            $deadline = [DateTime]::UtcNow.AddSeconds(20)
            while ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -eq 'Running') {
                if ([DateTime]::UtcNow -gt $deadline) { throw 'Task stop was not confirmed' }
                Start-Sleep -Milliseconds 200
            }
            Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
        }
    }
    default { throw 'Unsupported lifecycle operation' }
}
"""


def manage_service(root, core, action, executable, entrypoint):
    if os.name != "nt":
        raise ValueError("Windows task adapter requires Windows")
    args = subprocess.list2cmdline([str(entrypoint), "--root", str(root), "--core", str(core), "run"])
    payload = {"action": action, "executable": str(executable), "arguments": args, "root": str(root)}
    env = dict(os.environ, RK_VPN_TASK_INPUT=json.dumps(payload))
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", TASK_SCRIPT],
                   env=env, check=True, timeout=60)
