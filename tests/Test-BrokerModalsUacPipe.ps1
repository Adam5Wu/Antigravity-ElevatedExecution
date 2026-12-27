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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-uac-'
$tempRoot = $ctx.TempRoot
$runnerPath = $ctx.RunnerPath
$runnerCsPath = $ctx.RunnerCsPath
$helperPath = $ctx.HelperPath

if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir) -and (Test-Path -LiteralPath $ctx.EffectiveCacheDir -PathType Container)) {
    $runnerSha16 = (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerCsPath))).Substring(0, 16)
    $runnerCachedDll = Join-Path $ctx.EffectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
        try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
    }
}
. $runnerPath
Initialize-RunnerNativeTypes
. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

if (-not ('AeTestStdRedirect.StdOutSuppress' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace AeTestStdRedirect {
    public static class StdOutSuppress {
        [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll")] private static extern bool SetStdHandle(int nStdHandle, IntPtr handle);

        public static void RunMuted(Action action, Type helperIoType, string tempFilePath) {
            FieldInfo outField = helperIoType.GetField("_out", BindingFlags.NonPublic | BindingFlags.Static);
            IntPtr oldHandle = GetStdHandle(-11);
            using (var fs = new FileStream(tempFilePath, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite, 4096, FileOptions.DeleteOnClose)) {
                if (outField != null) outField.SetValue(null, null);
                SetStdHandle(-11, fs.SafeFileHandle.DangerousGetHandle());
                try {
                    action();
                }
                finally {
                    SetStdHandle(-11, oldHandle);
                    if (outField != null) outField.SetValue(null, null);
                }
            }
        }
    }
}
'@
}

try {
    Invoke-TestCase -Id 'A6-T1-05' -Name 'Real WriteExitCodeFrame -> PumpPipeStreamToEof unchecked((int)code) handles 0xC000013A and 0x80070005' -Body {
        $engine = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('In-process frame check')) -UacExitCode 1223
        $cases = @(
            @{ Hex = 'C000013A'; Expected = -1073741510 },
            @{ Hex = '80070005'; Expected = -2147024891 }
        )
        $resultsList = New-Object 'System.Collections.Generic.List[string]'
        $muteTmp = Join-Path $tempRoot ('mute_stdout_' + [Guid]::NewGuid().ToString('N') + '.tmp')
        [AeTestStdRedirect.StdOutSuppress]::RunMuted([System.Action]{
            foreach ($c in $cases) {
                $u = [uint32]::Parse($c.Hex, [System.Globalization.NumberStyles]::HexNumber)
                $code = [System.BitConverter]::ToInt32([System.BitConverter]::GetBytes($u), 0)
                $ms = New-Object System.IO.MemoryStream
                try {
                    [AgentElevation.RunnerNative]::WriteExitCodeFrame($ms, $code)
                    $ms.Position = 0
                    $got = $engine.PumpPipeStreamToEof($ms, "req-$($c.Hex)", [IntPtr]::Zero)
                    if ($got -ne $c.Expected) { throw "0x$($c.Hex): expected $($c.Expected), got $got" }
                    $resultsList.Add("0x$($c.Hex)->$got")
                } finally { $ms.Dispose() }
            }
        }, [AgentElevation.HelperIo], $muteTmp)
        ($resultsList -join ', ')
    }

    Invoke-TestCase -Id 'A6-T2-10' -Name 'UacPipeSession.PumpPipeStreamToEof fails closed (1204/1205, never 0 or 259) on missing-handle EOF and STILL_ACTIVE' -Body {
        $uacCsText = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'sidecars\broker\helper\UacPipeSession.cs') -StripCComments
        if ($uacCsText -notmatch '259|STILL_ACTIVE') {
            throw 'UacPipeSession.cs must explicitly guard STILL_ACTIVE (259)'
        }

        $muteTmp = Join-Path $tempRoot ('mute_uac_' + [Guid]::NewGuid().ToString('N') + '.tmp')
        $outcomes = New-Object 'System.Collections.Generic.List[string]'

        [AeTestStdRedirect.StdOutSuppress]::RunMuted([System.Action]{
            # 1. Clean pipe EOF without frame 3 and with IntPtr.Zero handle -> 1204 (never 0)
            $eng1 = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('EOF check')) -UacExitCode 1223
            $ms1 = New-Object System.IO.MemoryStream
            try {
                $rc1 = $eng1.PumpPipeStreamToEof($ms1, 'req-eof-zero', [IntPtr]::Zero)
                if ($rc1 -ne 1204) { throw "Expected 1204 on missing-handle clean EOF, got $rc1" }
                $outcomes.Add("eofZero=$rc1")
            } finally { $ms1.Dispose() }

            # 2. Error frame SHA256_MISMATCH without frame 3 -> 1205
            $eng2 = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('SHA check')) -UacExitCode 1223
            $ms2 = New-Object System.IO.MemoryStream
            try {
                $errPayload = [System.Text.Encoding]::UTF8.GetBytes('SHA256_MISMATCH:tampered')
                $ms2.WriteByte([byte]4)
                $ms2.Write([BitConverter]::GetBytes([uint32]$errPayload.Length), 0, 4)
                $ms2.Write($errPayload, 0, $errPayload.Length)
                $ms2.Position = 0
                $rc2 = $eng2.PumpPipeStreamToEof($ms2, 'req-sha-err', [IntPtr]::Zero)
                if ($rc2 -ne 1205) { throw "Expected 1205 on SHA256_MISMATCH frame, got $rc2" }
                $outcomes.Add("shaErr=$rc2")
            } finally { $ms2.Dispose() }

            # 3. Live still-running process handle (STILL_ACTIVE = 259) on clean EOF without frame 3 -> 1204 (never 259 or 0)
            $psiAlive = New-Object System.Diagnostics.ProcessStartInfo
            $psiAlive.FileName = Join-Path ([Environment]::SystemDirectory) 'ping.exe'
            $psiAlive.Arguments = '-n 20 127.0.0.1'
            $psiAlive.UseShellExecute = $false
            $psiAlive.RedirectStandardOutput = $true
            $psiAlive.CreateNoWindow = $true
            $aliveProc = [System.Diagnostics.Process]::Start($psiAlive)
            try {
                $eng3 = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('STILL_ACTIVE check')) -UacExitCode 1223
                $ms3 = New-Object System.IO.MemoryStream
                try {
                    $rc3 = $eng3.PumpPipeStreamToEof($ms3, 'req-still-active', $aliveProc.Handle)
                    if ($rc3 -ne 1204) { throw "Expected 1204 on STILL_ACTIVE process EOF, got $rc3" }
                    $outcomes.Add("stillActive=$rc3")
                } finally { $ms3.Dispose() }
            } finally {
                try { if (-not $aliveProc.HasExited) { $aliveProc.Kill() } } catch {}
                try { $aliveProc.Dispose() } catch {}
            }
        }, [AgentElevation.HelperIo], $muteTmp)

        "UacPipeSession fail-closed EOF verified ($($outcomes -join ', '))"
    }

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsUacPipe'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsUacPipe.ps1' -JsonReport $JsonReport)
