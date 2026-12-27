<#
.SYNOPSIS
Area 6 (Queue Reminder & UAC Pipe Modals): ReminderForm 96/144 DPI STA layout,
SW_HIDE modal visibility under Node.js, Helper EXE --interactive modal visibility,
and UacPipeSession frame / fail-closed EOF handling.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = '',
    [switch]$CiOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-exevis-'
$tempRoot = $ctx.TempRoot
    $helperPath = $ctx.HelperPath
    . $helperPath
    Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    $script:BgA6Repo08 = $null
    function Start-BgA6Repo08 {
        if ($null -ne $script:BgA6Repo08) { return }
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        $helperExe = Get-SharedHelperExe -Context $ctx
        $probeWinCsFile = Join-Path $tempRoot 'WinVisCheck.cs'
        $probeWinPs = Join-Path $tempRoot 'probe_exe_win.ps1'
        $probeWinCsCode = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class WinVisCheck {
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lp);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextLengthW(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder sb, int cap);
    public static string FindReminderWindow(uint targetPid) {
        string found = "";
        EnumWindows((h, lp) => {
            uint pid = 0; GetWindowThreadProcessId(h, out pid);
            if (pid != targetPid) return true;
            int len = GetWindowTextLengthW(h);
            string title = "";
            if (len > 0) { var sb = new StringBuilder(len + 1); GetWindowTextW(h, sb, sb.Capacity); title = sb.ToString(); }
            if (title.IndexOf("Pending Elevation Queue", StringComparison.Ordinal) < 0) return true;
            long st = IntPtr.Size == 8 ? GetWindowLongPtr64(h, -16).ToInt64() : (long)GetWindowLong32(h, -16);
            long ex = IntPtr.Size == 8 ? GetWindowLongPtr64(h, -20).ToInt64() : (long)GetWindowLong32(h, -20);
            found = h.ToInt64() + "|" + IsWindowVisible(h) + "|" + ((st & 0x10000000) != 0) + "|" + ((ex & 0x8) != 0);
            return false;
        }, IntPtr.Zero);
        return found;
    }
}
'@
        [System.IO.File]::WriteAllText($probeWinCsFile, $probeWinCsCode, $Utf8NoBom)

        $probeWinCode = @'
param([Parameter(Mandatory = $true)][int]$TargetPid, [Parameter(Mandatory = $true)][string]$CsPath)
Add-Type -Language CSharp -TypeDefinition ([System.IO.File]::ReadAllText($CsPath))
Write-Output ([WinVisCheck]::FindReminderWindow([uint32]$TargetPid))
'@
        [System.IO.File]::WriteAllText($probeWinPs, $probeWinCode, $Utf8Bom)

        $driverMjs = Join-Path $tempRoot 'exe_vis_driver.mjs'
        $driverJs = @'
import { spawn, execFileSync } from 'node:child_process';
const [exePath, probeWinPs, probeWinCsFile] = process.argv.slice(2);
const child = spawn(exePath, ['--interactive'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
let buf = '', stderrText = '', outcome = null;
const timer = setTimeout(() => { try { child.kill(); } catch {} console.error('TIMEOUT stderr=' + stderrText); process.exit(2); }, 35000);
child.stdin.write(JSON.stringify({ cmd: 'show_reminder', activeSummary: 'Phase 2 EXE visibility test', queueCount: 1 }) + '\n');
child.stdout.on('data', chunk => {
  buf += chunk.toString('utf8');
  let idx;
  while ((idx = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    let ev;
    try { ev = JSON.parse(line); } catch { continue; }
    if (ev.event === 'reminder_skipped') {
      outcome = { kind: 'skipped', ev };
      child.stdin.write(JSON.stringify({ cmd: 'shutdown' }) + '\n');
      child.stdin.end();
    } else if (ev.event === 'reminder_shown') {
      const probeOut = execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', probeWinPs, '-TargetPid', String(child.pid), '-CsPath', probeWinCsFile], { encoding: 'utf8', windowsHide: true }).trim();
      outcome = { kind: 'shown', ev, probeOut };
      child.stdin.write(JSON.stringify({ cmd: 'shutdown' }) + '\n');
      child.stdin.end();
    }
  }
});
child.stderr.on('data', d => { stderrText += d.toString('utf8'); });
child.on('close', code => {
  clearTimeout(timer);
  if (code !== 0) { console.error('EXE_EXIT=' + code + ' STDERR=' + stderrText); process.exit(code || 1); }
  process.stdout.write(JSON.stringify(outcome) + '\n');
});
'@
        [System.IO.File]::WriteAllText($driverMjs, $driverJs, $Utf8NoBom)
        $nl = Get-NodeLaunchSpec -Context $ctx
        $script:BgA6Repo08 = Start-BgChild -Context $ctx -FilePath $nl.FilePath -ArgumentList @($driverMjs, $helperExe, $probeWinPs, $probeWinCsFile) -Env $nl.Env -TimeoutMs 45000
    }
    Start-BgA6Repo08
    Invoke-TestCase -Id 'A6-REPO-08' -Name 'Repo AgentElevation.Helper.<sha16>.exe --interactive modal visibility (WS_VISIBLE + WS_EX_TOPMOST) under Node windowsHide:true' -Body {
        Start-BgA6Repo08
        $dr = Wait-BgChild -Context $ctx -Handle $script:BgA6Repo08
        if ($dr.ExitCode -ne 0) { throw "Helper EXE --interactive visibility driver failed (exit=$($dr.ExitCode)): out=$($dr.Stdout) err=$($dr.Stderr)" }
        $res = (($dr.Stdout.Trim() -split "`r?`n")[-1]) | ConvertFrom-Json -ErrorAction Stop
        $td = ([AgentElevation.PreflightNative]::ProbeSessionState()).ThreadDesktop
        if ($res.kind -eq 'skipped') {
            if ($res.ev.exitCode -ne 1202 -or $res.ev.code -ne 'E_SESSION_NOT_INTERACTIVE') {
                throw "Expected 1202 E_SESSION_NOT_INTERACTIVE on reminder_skipped, got: $($dr.Stdout)"
            }
            if ($td -like 'exebox-*' -or $CiOnly) {
                Skip-TestCase "Helper EXE --interactive failed closed (1202 / reminder_skipped) on $td; modal-show requires unlocked WinSta0\Default"
            }
            throw "Unexpected reminder_skipped on desktop ${td}: $($dr.Stdout)"
        }
        if ($res.kind -ne 'shown' -or [string]::IsNullOrWhiteSpace($res.probeOut)) {
            throw "ReminderForm window not found for Helper EXE --interactive: $($dr.Stdout)"
        }
        $parts = $res.probeOut.Split('|')
        if ($parts.Length -ne 4 -or $parts[1] -ne 'True' -or $parts[2] -ne 'True' -or $parts[3] -ne 'True') {
            throw "Helper EXE ReminderForm failed visibility/topmost check (hwnd|vis|WS_VISIBLE|WS_EX_TOPMOST): $($res.probeOut)"
        }
        "Verified Helper EXE --interactive ReminderForm under Node windowsHide:true on ${td}: $($res.probeOut)"
    }

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsExeVis'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsExeVis.ps1' -JsonReport $JsonReport)
