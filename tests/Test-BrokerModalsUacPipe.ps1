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

    Invoke-TestCase -Id 'A6-T2-11' -Name 'C# compilation and _uacCompleted / Hide-before-Close / uac_approved contracts' -Body {
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        $uacCompletedField = [AgentElevation.BrokerEngine].GetField('_uacCompleted', $flags)
        if ($null -eq $uacCompletedField -or $uacCompletedField.FieldType -ne [int]) {
            throw 'Compiled BrokerEngine must declare private int _uacCompleted'
        }
        $closeClick1Method = [AgentElevation.BrokerEngine].GetMethod('CloseClick1FormAsync', $flags)
        if ($null -eq $closeClick1Method) {
            throw 'Compiled BrokerEngine must declare CloseClick1FormAsync()'
        }

        $engineCs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'sidecars\broker\helper\BrokerEngine.cs') -StripCComments
        $uacCs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'sidecars\broker\helper\UacPipeSession.cs') -StripCComments
        $click1Cs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'sidecars\broker\helper\Click1Dialog.cs') -StripCComments

        if ($engineCs -notmatch 'Interlocked\.Exchange\s*\(\s*ref\s+_uacCompleted\s*,\s*0\s*\)') {
            throw 'BrokerEngine.cs must reset _uacCompleted to 0 in StartRequestInitialPhase'
        }
        $closeFormIdx = $engineCs.IndexOf('void CloseFormAsync(', [System.StringComparison]::Ordinal)
        if ($closeFormIdx -lt 0) { throw 'CloseFormAsync() not found in BrokerEngine.cs' }
        $closeFormSlice = $engineCs.Substring($closeFormIdx, [Math]::Min(400, $engineCs.Length - $closeFormIdx))
        if ($closeFormSlice -notmatch 'beforeClose\s*\(\s*\)[\s\S]{0,200}\.Close\s*\(\s*\)') {
            throw 'BrokerEngine.cs CloseFormAsync() must invoke beforeClose() before Close()'
        }

        $closeIdx = $engineCs.IndexOf('void CloseClick1FormAsync()', [System.StringComparison]::Ordinal)
        if ($closeIdx -lt 0) { throw 'CloseClick1FormAsync() not found in BrokerEngine.cs' }
        $closeSlice = $engineCs.Substring($closeIdx, [Math]::Min(600, $engineCs.Length - $closeIdx))
        if ($closeSlice -notmatch 'CloseFormAsync\s*\(\s*f\s*,[\s\S]{0,400}\.Hide\s*\(\s*\)') {
            throw 'BrokerEngine.cs CloseClick1FormAsync() must call Hide() before Close()'
        }

        $shellIdx = $uacCs.IndexOf('ShellExecuteExW', [System.StringComparison]::Ordinal)
        if ($shellIdx -lt 0) { throw 'ShellExecuteExW not found in UacPipeSession.cs' }
        $uacSlice = $uacCs.Substring($shellIdx, [Math]::Min(1200, $uacCs.Length - $shellIdx))
        $uacSetMatch = [regex]::Match($uacSlice, 'Interlocked\.Exchange\s*\(\s*ref\s+_uacCompleted\s*,\s*1\s*\)')
        $uacCloseMatch = [regex]::Match($uacSlice, 'CloseClick1FormAsync\s*\(\s*\)')
        $uacNotLaunchedMatch = [regex]::Match($uacSlice, 'if\s*\(\s*!\s*launched\s*\)')
        $uacApprovedMatch = [regex]::Match($uacSlice, 'Emit\s*\(\s*"uac_approved"\s*,\s*req\.RequestId\s*\)')
        $beginWaitMatch = [regex]::Match($uacSlice, 'BeginWaitForConnection\s*\(')
        if (-not $uacSetMatch.Success -or -not $uacCloseMatch.Success -or -not $uacNotLaunchedMatch.Success -or -not $uacApprovedMatch.Success -or -not $beginWaitMatch.Success) {
            throw 'UacPipeSession.cs missing _uacCompleted=1, CloseClick1FormAsync(), or uac_approved emission around ShellExecuteExW'
        }
        if ($uacSetMatch.Index -gt $uacNotLaunchedMatch.Index -or $uacCloseMatch.Index -gt $uacNotLaunchedMatch.Index) {
            throw 'UacPipeSession.cs must set _uacCompleted=1 and call CloseClick1FormAsync() immediately upon ShellExecuteExW return'
        }
        if ($uacApprovedMatch.Index -lt $uacNotLaunchedMatch.Index -or $uacApprovedMatch.Index -gt $beginWaitMatch.Index) {
            throw 'UacPipeSession.cs must emit uac_approved after !launched check and before BeginWaitForConnection'
        }

        if ($click1Cs -notmatch 'current\s*==\s*DECISION_PROCEED\s*&&\s*Volatile\.Read\s*\(\s*ref\s+_uacCompleted\s*\)\s*==\s*0') {
            throw 'Click1Dialog.cs FormClosing must guard DECISION_PROCEED with _uacCompleted == 0'
        }
        'Verified C# compilation, _uacCompleted monotonic guard, Hide()-before-Close(), and uac_approved emission'
    }

    Invoke-TestCase -Id 'A6-T2-12' -Name 'Type-4 runner_error emits no trailing exit JSONL frame and ERROR_CANCELLED emits a single uac_denied' -Body {
        $probeScript = @'
param(
    [Parameter(Mandatory = $true)][string]$HelperPath,
    [Parameter(Mandatory = $true)][string]$CacheDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. $HelperPath
Initialize-BrokerHelperTypes -CacheDir $CacheDir

foreach ($item in @(
    @{ ReqId = 'req-sha'; Payload = 'SHA256_MISMATCH:tampered'; ExpectCode = 1205 },
    @{ ReqId = 'req-run'; Payload = 'RUNNER_ERROR:boom'; ExpectCode = 1204 }
)) {
    $eng = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('type4 JSONL check')) -UacExitCode 1223
    try {
        $ms = New-Object System.IO.MemoryStream
        try {
            $errBytes = [System.Text.Encoding]::UTF8.GetBytes($item.Payload)
            $ms.WriteByte([byte]4)
            $ms.Write([BitConverter]::GetBytes([uint32]$errBytes.Length), 0, 4)
            $ms.Write($errBytes, 0, $errBytes.Length)
            $ms.Position = 0
            $rc = $eng.PumpPipeStreamToEof($ms, $item.ReqId, [IntPtr]::Zero)
            if ($rc -ne $item.ExpectCode) {
                throw "Expected exit code $($item.ExpectCode) for $($item.ReqId), got $rc"
            }
        } finally {
            $ms.Dispose()
        }
    } finally {
        $eng.Dispose()
    }
}
[AgentElevation.HelperIo]::Flush()
'@
        $cacheArg = if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' }
        $res = Invoke-Child -PsText $probeScript -PsArgs @('-HelperPath', $helperPath, '-CacheDir', $cacheArg) -TimeoutMs 25000
        if ($res.ExitCode -ne 0) {
            throw "Type-4 JSONL child probe failed (exit=$($res.ExitCode)): $($res.Stderr) $($res.Stdout)"
        }
        $lines = @($res.Stdout -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $events = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
        $exitEvents = @($events | Where-Object { $_.event -eq 'exit' })
        if ($exitEvents.Count -ne 0) {
            throw "Type-4 frame must emit zero trailing exit JSONL lines, got: $($res.Stdout)"
        }
        $errEvents = @($events | Where-Object { $_.event -eq 'runner_error' })
        if ($errEvents.Count -ne 2 -or
            $errEvents[0].requestId -ne 'req-sha' -or $errEvents[0].code -ne 'SHA256_MISMATCH' -or $errEvents[0].detail -ne 'tampered' -or
            $errEvents[1].requestId -ne 'req-run' -or $errEvents[1].code -ne 'RUNNER_ERROR' -or $errEvents[1].detail -ne 'boom') {
            throw "Unexpected runner_error JSONL events: $($res.Stdout)"
        }

        $uacCs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'sidecars\broker\helper\UacPipeSession.cs') -StripCComments
        $uacDeniedMatches = [regex]::Matches($uacCs, 'Emit\s*\(\s*"uac_denied"')
        if ($uacDeniedMatches.Count -ne 1) {
            throw "Expected exactly one Emit(""uac_denied"", ...) in UacPipeSession.cs, found $($uacDeniedMatches.Count)"
        }
        if ($uacCs -notmatch 'if\s*\(\s*winErr\s*==\s*NativeMethods\.ERROR_CANCELLED\s*\)\s*\{\s*if\s*\(\s*TryClaimTerminal\s*\(\s*\)\s*\)\s*Emit\s*\(\s*"uac_denied"\s*,\s*req\.RequestId\s*\)\s*;\s*\}\s*else\s*\{\s*EmitRunnerError\s*\(') {
            throw 'UacPipeSession.cs ERROR_CANCELLED branch must guard single uac_denied via TryClaimTerminal() and route non-cancelled errors to EmitRunnerError()'
        }

        'Verified type-4 runner_error emits zero exit JSONL lines and ERROR_CANCELLED emits single TryClaimTerminal-guarded uac_denied'
    }

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsUacPipe'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsUacPipe.ps1' -JsonReport $JsonReport)
