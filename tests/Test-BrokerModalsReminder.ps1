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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-rem-'
$tempRoot = $ctx.TempRoot
$helperPath = $ctx.HelperPath

. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })


try {
    $script:BgA6Repo02 = $null
    $script:BgStaProbes = $null
    $script:StaProbes = @{}
    $staProbePs1 = Join-Path $tempRoot 'sta_reminder_probe.ps1'
    $staProbeCode = @'
param(
    [Parameter(Mandatory = $true)][string]$HelperPath,
    [Parameter(Mandatory = $true)][string]$OutJsonPath,
    [int]$DpiAware = 0,
    [string]$CacheDir = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. $HelperPath
Initialize-BrokerHelperTypes -CacheDir $CacheDir
if ($DpiAware -ne 0) {
    [AgentElevation.BrokerEngine]::EnsureDpiAwareness()
}

$dpiScale = [double][AgentElevation.BrokerEngine]::GetSystemDpiScale()

function New-StubEngine {
    New-BrokerEngine `
        -PreflightResult ([AgentElevation.PreflightResult]::Pass('STA probe')) `
        -UacExitCode 1223
}

function Invoke-ModalShown([System.Windows.Forms.Form]$Form, [int]$TimeoutMs, [scriptblock]$OnShown, [bool]$AutoClose = $true) {
    $Form.Opacity = 0.0
    $Form.ShowInTaskbar = $false
    $script:modalErr = $null
    $script:modalTimedOut = $false
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = $TimeoutMs
    $timer.Add_Tick({ $script:modalTimedOut = $true; $timer.Stop(); try { $Form.Close() } catch {} })
    $Form.Add_Shown({
        try { & $OnShown }
        catch { $script:modalErr = $_.Exception.ToString() }
        finally {
            if ($AutoClose -or $null -ne $script:modalErr) {
                $timer.Stop()
                $null = $Form.BeginInvoke([System.Action]{ $Form.Close() })
            }
        }
    })
    $timer.Start()
    [System.Windows.Forms.Application]::Run($Form)
    $timer.Dispose()
    $Form.Dispose()
    if ($null -ne $script:modalErr) { throw $script:modalErr }
    if ($script:modalTimedOut) { throw "Modal timed out (>${TimeoutMs}ms)" }
}

$subResults = [ordered]@{ dpiAware = ($DpiAware -ne 0); dpiScale = $dpiScale }

function Run-SubCase([string]$Key, [scriptblock]$Body) {
    try {
        $data = & $Body
        $subResults[$Key] = [ordered]@{ ok = $true; data = $data }
    } catch {
        $subResults[$Key] = [ordered]@{ ok = $false; error = $_.Exception.Message }
    }
}

Run-SubCase 'reminderLayout' {
    $engine = New-StubEngine
    $extremeLines = 1..45 | ForEach-Object { "Line $_`: Verify extreme multi-line active task summary clamps at 75% working area height with AutoScroll enabled and zero button explosion" }
    $cases = @(
        @{ Name = 'short'; Summary = 'Short task (req-short001)'; QueueCount = 1 },
        @{ Name = 'long_multiline'; Summary = "Long multi-line elevated task reason wrapping across several lines at 144 DPI without bottom label cropping`nSecond line: C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1 -Verify (req-long000001)"; QueueCount = 3 },
        @{ Name = 'clamped_extreme'; Summary = ($extremeLines -join "`n"); QueueCount = 5 }
    )
    $records = @()
    foreach ($c in $cases) {
        $form = $engine.BuildReminderForm([string]$c.Summary, [int]$c.QueueCount)
        $handleBeforeShow = $form.IsHandleCreated
        $script:cap = $null
        Invoke-ModalShown $form 20000 {
            $form.PerformLayout()
            [System.Windows.Forms.Application]::DoEvents()
            $root = @($form.Controls | Where-Object { $_ -is [System.Windows.Forms.TableLayoutPanel] -and $_.Name -eq 'root' })[0]
            $scrollHost = @($root.Controls | Where-Object { $_ -is [System.Windows.Forms.Panel] -and $_.Name -eq 'scrollHost' })[0]
            $contentTable = @($scrollHost.Controls | Where-Object { $_ -is [System.Windows.Forms.TableLayoutPanel] -and $_.Name -eq 'contentTable' })[0]
            $labels = @($contentTable.Controls | Where-Object { $_ -is [System.Windows.Forms.Label] })
            $lblTitle = @($labels | Where-Object { $_.Name -eq 'lblTitle' })[0]
            $lblActive = @($labels | Where-Object { $_.Name -eq 'lblActive' })[0]
            $lblHint = @($labels | Where-Object { $_.Name -eq 'lblHint' })[0]
            $btnPanel = @($root.Controls | Where-Object { $_ -is [System.Windows.Forms.FlowLayoutPanel] -and $_.Name -eq 'btnPanel' })[0]
            $btnDismiss = @($btnPanel.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Name -eq 'btnDismiss' })[0]
            $contentPref = $contentTable.GetPreferredSize((New-Object System.Drawing.Size($contentTable.Width, 0)))
            $hintPref = $lblHint.GetPreferredSize((New-Object System.Drawing.Size($lblHint.MaximumSize.Width, 0)))
            $activePref = $lblActive.GetPreferredSize((New-Object System.Drawing.Size($lblActive.MaximumSize.Width, 0)))
            $btnPre = $form.ClientRectangle.Contains($form.RectangleToClient($btnDismiss.RectangleToScreen($btnDismiss.ClientRectangle)))
            if ($scrollHost.AutoScroll) {
                $scrollHost.AutoScrollPosition = New-Object System.Drawing.Point(0, $scrollHost.DisplayRectangle.Height)
                $form.PerformLayout(); [System.Windows.Forms.Application]::DoEvents()
            }
            $script:cap = [ordered]@{
                caseName = $c.Name; dpiScale = $dpiScale; handleBeforeShow = $handleBeforeShow
                autoScaleMode = $form.AutoScaleMode.ToString()
                clientSize = @{ w = $form.ClientSize.Width; h = $form.ClientSize.Height }
                rootClientSize = @{ w = $root.ClientSize.Width; h = $root.ClientSize.Height }
                rootAutoScroll = $root.AutoScroll; contentAutoScroll = $contentTable.AutoScroll
                rootRowCount = $root.RowCount; rootRowTypes = @($root.RowStyles | ForEach-Object { $_.SizeType.ToString() })
                rootRowHeights = @($root.GetRowHeights())
                contentRowCount = $contentTable.RowCount; contentRowTypes = @($contentTable.RowStyles | ForEach-Object { $_.SizeType.ToString() })
                contentPrefHeight = $contentPref.Height
                scrollHostAutoScroll = $scrollHost.AutoScroll
                scrollHostClientSize = @{ w = $scrollHost.ClientSize.Width; h = $scrollHost.ClientSize.Height }
                scrollHostDispSize = @{ w = $scrollHost.DisplayRectangle.Width; h = $scrollHost.DisplayRectangle.Height }
                scrollHostBottom = $scrollHost.Bottom
                verticalScrollVis = $scrollHost.VerticalScroll.Visible; horizontalScrollVis = $scrollHost.HorizontalScroll.Visible
                lblTitleBottom = $lblTitle.Bottom; lblActiveTop = $lblActive.Top; lblActiveBottom = $lblActive.Bottom
                lblActiveHeight = $lblActive.Height; lblActivePrefHeight = $activePref.Height
                lblHintText = $lblHint.Text; lblHintTop = $lblHint.Top; lblHintBottom = $lblHint.Bottom
                lblHintHeight = $lblHint.Height; lblHintPrefHeight = $hintPref.Height
                btnPanelDock = $btnPanel.Dock.ToString(); btnPanelAnchor = $btnPanel.Anchor.ToString()
                btnPanelTop = $btnPanel.Top; btnPanelBottom = $btnPanel.Bottom; btnPanelHeight = $btnPanel.Height
                btnDismissInBoundsPre = $btnPre
                btnDismissInBoundsPost = $form.ClientRectangle.Contains($form.RectangleToClient($btnDismiss.RectangleToScreen($btnDismiss.ClientRectangle)))
                btnPanelInBoundsPost = $form.ClientRectangle.Contains($form.RectangleToClient($btnPanel.RectangleToScreen($btnPanel.ClientRectangle)))
                lblHintInScrollHostPost = $scrollHost.ClientRectangle.Contains($scrollHost.RectangleToClient($lblHint.RectangleToScreen($lblHint.ClientRectangle)))
                workingAreaHeight = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea.Height
            }
        }
        $records += $script:cap
    }
    $records
}

[System.IO.File]::WriteAllText($OutJsonPath, ($subResults | ConvertTo-Json -Depth 9), (New-Object System.Text.UTF8Encoding($false)))
'@

    function Start-StaProbesAsync {
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 2) { return }
        if (-not (Test-Path -LiteralPath $staProbePs1 -PathType Leaf)) {
            [System.IO.File]::WriteAllText($staProbePs1, $staProbeCode, $Utf8Bom)
        }
        $staCache = Get-SharedHelperCacheDir -Context $ctx
        $out0 = Join-Path $tempRoot 'sta_rem_probe_0.json'
        $out1 = Join-Path $tempRoot 'sta_rem_probe_1.json'
        $h0 = Start-BgChild -Context $ctx -PsFile $staProbePs1 -PsArgs @('-HelperPath', $helperPath, '-OutJsonPath', $out0, '-DpiAware', '0', '-CacheDir', $staCache) -Sta -TimeoutMs 60000
        $h1 = Start-BgChild -Context $ctx -PsFile $staProbePs1 -PsArgs @('-HelperPath', $helperPath, '-OutJsonPath', $out1, '-DpiAware', '1', '-CacheDir', $staCache) -Sta -TimeoutMs 60000
        $script:BgStaProbes = @(
            [pscustomobject]@{ Flag = 0; OutJson = $out0; Handle = $h0 },
            [pscustomobject]@{ Flag = 1; OutJson = $out1; Handle = $h1 }
        )
    }

    function Start-BgA6Repo02 {
        if ($null -ne $script:BgA6Repo02) { return }
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        $probeCsFile = Join-Path $tempRoot 'broker_vis_probe.cs'
        $probePs1 = Join-Path $tempRoot 'broker_vis_probe.ps1'
        $driverMjs = Join-Path $tempRoot 'broker_vis_driver.mjs'

        $probeCsCode = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace AeBrokerVisProbe {
    public static class Native {
        [StructLayout(LayoutKind.Sequential)]
        private struct STARTUPINFOW {
            public uint cb; public IntPtr lpReserved; public IntPtr lpDesktop; public IntPtr lpTitle;
            public uint dwX; public uint dwY; public uint dwXSize; public uint dwYSize;
            public uint dwXCountChars; public uint dwYCountChars; public uint dwFillAttribute;
            public uint dwFlags; public ushort wShowWindow; public ushort cbReserved2;
            public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
        }
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("kernel32.dll")] private static extern void GetStartupInfoW(out STARTUPINFOW lpStartupInfo);
        [DllImport("kernel32.dll")] private static extern IntPtr GetConsoleWindow();
        [DllImport("kernel32.dll")] private static extern uint GetCurrentProcessId();
        [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);
        [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextLengthW(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        private static long GetWindowLongAny(IntPtr hWnd, int nIndex) {
            return IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, nIndex).ToInt64() : (long)GetWindowLong32(hWnd, nIndex);
        }

        public static Dictionary<string, object> GetStartupInfoDict() {
            STARTUPINFOW si = new STARTUPINFOW();
            si.cb = (uint)Marshal.SizeOf(typeof(STARTUPINFOW));
            GetStartupInfoW(out si);
            var d = new Dictionary<string, object>();
            d["event"] = "startup_info";
            d["dwFlags"] = unchecked((int)si.dwFlags);
            d["wShowWindow"] = (int)si.wShowWindow;
            d["consoleHwnd"] = GetConsoleWindow().ToInt64();
            return d;
        }

        public static List<Dictionary<string, object>> ProbeOwnWindows(string titleContains) {
            uint selfPid = GetCurrentProcessId();
            var matches = new List<Dictionary<string, object>>();
            EnumWindows((hWnd, lParam) => {
                uint pid = 0; GetWindowThreadProcessId(hWnd, out pid);
                if (pid != selfPid) return true;
                int len = GetWindowTextLengthW(hWnd);
                string title = string.Empty;
                if (len > 0) {
                    var sb = new StringBuilder(len + 1);
                    GetWindowTextW(hWnd, sb, sb.Capacity);
                    title = sb.ToString();
                }
                if (!string.IsNullOrEmpty(titleContains) && title.IndexOf(titleContains, StringComparison.Ordinal) < 0) return true;
                var item = new Dictionary<string, object>();
                item["hwnd"] = hWnd.ToInt64();
                item["title"] = title;
                item["visible"] = IsWindowVisible(hWnd);
                item["style"] = GetWindowLongAny(hWnd, -16);
                item["exStyle"] = GetWindowLongAny(hWnd, -20);
                matches.Add(item);
                return true;
            }, IntPtr.Zero);
            return matches;
        }
    }

    public sealed class StdinProxyReader : TextReader {
        private readonly StreamReader _inner;
        public string TitleFilter { get; set; }
        public StdinProxyReader(StreamReader inner, string titleFilter) {
            _inner = inner;
            TitleFilter = titleFilter ?? string.Empty;
        }
        public override string ReadLine() {
            while (true) {
                string line = _inner.ReadLine();
                if (line == null) return null;
                if (line.Trim() == "__PROBE_WIN__") {
                    var res = new Dictionary<string, object>();
                    res["event"] = "probe_result";
                    res["filter"] = TitleFilter;
                    res["windows"] = Native.ProbeOwnWindows(TitleFilter);
                    MethodInfo emit = null;
                    foreach (Assembly asm in AppDomain.CurrentDomain.GetAssemblies()) {
                        Type t = asm.GetType("AgentElevation.BrokerEngine", false);
                        if (t != null) { emit = t.GetMethod("EmitJson", BindingFlags.Public | BindingFlags.Static); if (emit != null) break; }
                    }
                    if (emit == null) throw new InvalidOperationException("BrokerEngine.EmitJson not found");
                    emit.Invoke(null, new object[] { res });
                    continue;
                }
                return line;
            }
        }
    }
}
'@

        $probeCode = @'
param(
    [Parameter(Mandatory = $true)][string]$HelperPath,
    [Parameter(Mandatory = $true)][string]$CsPath,
    [Parameter(Mandatory = $true)][ValidateSet('click1', 'reminder')][string]$Mode,
    [string]$CacheDir = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. $HelperPath
Initialize-BrokerHelperTypes -CacheDir $CacheDir
Add-Type -TypeDefinition ([System.IO.File]::ReadAllText($CsPath, [System.Text.Encoding]::UTF8)) -Language CSharp

$stdinReader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), (New-Object System.Text.UTF8Encoding($false)))
$pf = [AgentElevation.PreflightResult]::Pass('Regression test mock preflight')
$titleFilter = if ($Mode -eq 'click1') { 'Elevation Request' } else { 'Pending Elevation Queue' }

[AgentElevation.BrokerEngine]::EmitJson([AeBrokerVisProbe.Native]::GetStartupInfoDict())

$engine = New-BrokerEngine -PreflightResult $pf -UacExitCode 1223
$proxy = New-Object AeBrokerVisProbe.StdinProxyReader($stdinReader, $titleFilter)
$engine.StartStdinReaderThread($proxy)
$rc = $engine.RunMainLoop()
exit $rc
'@

        $driverCode = @'
import { spawn } from 'node:child_process';
const [probePs1, helperPath, csPath, cacheDir] = process.argv.slice(2);

function runProbe(mode) {
  return new Promise((resolve, reject) => {
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', probePs1, '-HelperPath', helperPath, '-CsPath', csPath, '-Mode', mode];
    if (cacheDir) args.push('-CacheDir', cacheDir);
    const child = spawn('powershell.exe', args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let buf = '', stderrText = '';
    let startupInfo = null, probe = null, decisionEvent = null, shownCount = 0;
    const killTimer = setTimeout(() => { try { child.kill(); } catch {} reject(new Error(`${mode} TIMEOUT stderr=${stderrText}`)); }, 35000);

    function handleEvent(ev) {
      if (ev.event === 'startup_info') {
        startupInfo = ev;
        if (mode === 'click1') {
          child.stdin.write(JSON.stringify({
            cmd: 'start_request', requestId: 'req-vis-click1',
            runnerPath: 'C:\\Program Files\\AgentElevation\\Invoke-ElevatedRunner.ps1',
            manifestFile: 'C:\\Windows\\Temp\\nonexistent.json',
            manifestSha256: '0'.repeat(64), normalWindow: false, click1TimeoutSeconds: 30,
            reason: 'Regression test Click1 SW_HIDE visibility', workDir: 'C:\\Windows', args: [],
            scriptPreview: 'Write-Output "visibility-regression-test"', scriptTruncated: false
          }) + '\n');
        } else {
          child.stdin.write(JSON.stringify({ cmd: 'show_reminder', activeSummary: 'Regression test active task', queueCount: 2 }) + '\n');
        }
      } else if (mode === 'click1' && ev.event === 'click1_shown') {
        shownCount++;
        if (shownCount === 1) child.stdin.write('__PROBE_WIN__\n');
      } else if (mode === 'click1' && ev.event === 'probe_result' && ev.filter === 'Elevation Request') {
        probe = ev;
        child.stdin.write(JSON.stringify({ cmd: 'deny', requestId: 'req-vis-click1' }) + '\n');
      } else if (mode === 'click1' && ev.event === 'click1_decision') {
        decisionEvent = ev;
        child.stdin.write(JSON.stringify({ cmd: 'shutdown' }) + '\n');
        child.stdin.end();
      } else if (mode === 'reminder' && ev.event === 'reminder_shown') {
        shownCount++;
        if (shownCount === 1) child.stdin.write('__PROBE_WIN__\n');
      } else if (mode === 'reminder' && ev.event === 'probe_result' && ev.filter === 'Pending Elevation Queue') {
        probe = ev;
        child.stdin.write(JSON.stringify({ cmd: 'shutdown' }) + '\n');
        child.stdin.end();
      }
    }

    child.stdout.on('data', chunk => {
      buf += chunk.toString('utf8');
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try { handleEvent(JSON.parse(line)); } catch {}
      }
    });
    child.stderr.on('data', d => { stderrText += d.toString('utf8'); });
    child.on('error', err => { clearTimeout(killTimer); reject(err); });
    child.on('close', code => {
      clearTimeout(killTimer);
      if (code !== 0) reject(new Error(`${mode} CHILD_EXIT=${code} STDERR=${stderrText}`));
      else resolve({ startupInfo, shownCount, probe, decisionEvent });
    });
  });
}

Promise.all([runProbe('click1'), runProbe('reminder')])
  .then(([click1, reminder]) => {
    process.stdout.write(JSON.stringify({ click1, reminder }) + '\n');
  })
  .catch(err => {
    console.error(err.message || String(err));
    process.exit(1);
  });
'@
        [System.IO.File]::WriteAllText($probeCsFile, $probeCsCode, $Utf8NoBom)
        [System.IO.File]::WriteAllText($probePs1, $probeCode, $Utf8Bom)
        [System.IO.File]::WriteAllText($driverMjs, $driverCode, $Utf8NoBom)
        $visCache = Get-SharedHelperCacheDir -Context $ctx
        $nl = Get-NodeLaunchSpec -Context $ctx
        $script:BgA6Repo02 = Start-BgChild -Context $ctx -FilePath $nl.FilePath -ArgumentList @($driverMjs, $probePs1, $helperPath, $probeCsFile, $visCache) -Env $nl.Env -TimeoutMs 45000
    }
    function Confirm-StaProbesReady {
        if ($script:StaProbes.Count -eq 2) { return }
        Start-StaProbesAsync
        foreach ($item in $script:BgStaProbes) {
            $r = Wait-BgChild -Context $ctx -Handle $item.Handle
            $flag = $item.Flag
            $outJson = $item.OutJson
            if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $outJson -PathType Leaf)) {
                throw "Consolidated Reminder STA probe (DpiAware=$flag) failed (exit=$($r.ExitCode)): out=$($r.Stdout) err=$($r.Stderr)"
            }
            $data = (Get-Content -LiteralPath $outJson -Raw -Encoding UTF8) | ConvertFrom-Json
            $script:StaProbes[$flag] = [pscustomobject]@{ Data = $data; Stdout = $r.Stdout }
        }
    }

    function Get-StaProbeResult([int]$DpiFlag) {
        Confirm-StaProbesReady
        return $script:StaProbes[$DpiFlag]
    }

    function Confirm-SubCaseOk($ProbeObj, [string]$Key) {
        $sc = $ProbeObj.Data.$Key
        if (-not $sc) { throw "Missing subcase '$Key' in STA probe output" }
        if (-not $sc.ok) { throw "STA subcase '$Key' failed: $($sc.error)" }
        return $sc.data
    }

    Start-StaProbesAsync
    if (-not $CiOnly) {
        Start-BgA6Repo02
    }
    Invoke-TestCase -Id 'A6-REPO-02' -Name 'Repo BrokerEngine Click1Form & ReminderForm visible under Node windowsHide:true (2 parallel SW_HIDE spawns)' -Body {
        if ($CiOnly) {
            $st = [AgentElevation.PreflightNative]::ProbeSessionState()
            if ($st.SessionId -eq 0 -or $st.WinSta -cne 'WinSta0' -or -not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default' -or $st.ThreadDesktop -like 'exebox-*') {
                Skip-TestCase "Skipped in -CiOnly on non-interactive runner desktop ($($st.ThreadDesktop))"
            }
        }
        Start-BgA6Repo02
        $dr = Wait-BgChild -Context $ctx -Handle $script:BgA6Repo02
        if ($dr.ExitCode -ne 0) { throw "BrokerEngine visibility probe failed (exit=$($dr.ExitCode)): out=$($dr.Stdout) err=$($dr.Stderr)" }
        $jsonLine = ($dr.Stdout.Trim() -split "`r?`n")[-1]
        $res = $jsonLine | ConvertFrom-Json -ErrorAction Stop

        foreach ($modeInfo in @(@{ Key = 'click1'; Res = $res.click1 }, @{ Key = 'reminder'; Res = $res.reminder })) {
            $si = $modeInfo.Res.startupInfo
            if (-not $si -or (([int64]$si.dwFlags -band 1) -eq 0) -or [int]$si.wShowWindow -ne 0 -or [int64]$si.consoleHwnd -ne 0) {
                throw "$($modeInfo.Key) did not reproduce STARTF_USESHOWWINDOW + SW_HIDE + consoleHwnd=0: $jsonLine"
            }
            if ([int]$modeInfo.Res.shownCount -ne 1) { throw "$($modeInfo.Key) expected shownCount=1: $jsonLine" }
        }
        if (-not $res.click1.decisionEvent -or $res.click1.decisionEvent.decision -ne 'deny') { throw "click1 expected clean deny teardown: $jsonLine" }

        $summaries = @()
        foreach ($pair in @(@{ Label = 'click1'; Probe = $res.click1.probe }, @{ Label = 'reminder'; Probe = $res.reminder.probe })) {
            if (-not $pair.Probe -or $pair.Probe.windows.Count -ne 1) { throw "$($pair.Label) expected 1 probed window: $jsonLine" }
            $win = $pair.Probe.windows[0]
            if (-not [bool]$win.visible) { throw "$($pair.Label) IsWindowVisible=false: $jsonLine" }
            if (([int64]$win.style -band 0x10000000) -eq 0) { throw "$($pair.Label) missing WS_VISIBLE: $jsonLine" }
            if (([int64]$win.exStyle -band 0x8) -eq 0) { throw "$($pair.Label) missing WS_EX_TOPMOST: $jsonLine" }
            $summaries += "$($pair.Label)(hwnd=$($win.hwnd),vis=$($win.visible))"
        }
        "Verified BrokerEngine under 2 parallel Node windowsHide:true spawns: $($summaries -join '; ')"
    }
    Invoke-TestCase -Id 'A6-REPO-03' -Name 'Repo BrokerEngine BuildReminderForm AutoScaleMode.None, Panel scrollHost, 96/144 DPI zero crop, and AutoScroll clamp' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0, 1)) {
            $probe = Get-StaProbeResult $dpiFlag
            $recs = @(Confirm-SubCaseOk $probe 'reminderLayout')
            if ($recs.Count -ne 3) { throw "Expected 3 ReminderForm records (dpiFlag=$dpiFlag), got $($recs.Count)" }
            if ($dpiFlag -eq 0 -and [Math]::Abs([double]$recs[0].dpiScale - 1.0) -gt 0.01) { throw "Expected 96 DPI (1.0), got $($recs[0].dpiScale)" }
            if ($dpiFlag -eq 1 -and [double]$recs[0].dpiScale -lt 1.0) { throw "Expected dpiScale >= 1.0, got $($recs[0].dpiScale)" }

            foreach ($r in $recs) {
                $tag = "dpi=$($r.dpiScale)/$($r.caseName)"
                if ($r.handleBeforeShow) { throw "${tag}: BuildReminderForm created Handle prematurely" }
                if ($r.autoScaleMode -ne 'None') { throw "${tag}: expected AutoScaleMode=None, got $($r.autoScaleMode)" }
                if ($r.rootAutoScroll -or $r.contentAutoScroll) { throw "${tag}: TableLayoutPanel must NOT enable AutoScroll" }
                if ($r.rootRowCount -ne 2 -or $r.rootRowTypes[0] -ne 'Percent' -or $r.rootRowTypes[1] -ne 'AutoSize') { throw "${tag}: unexpected root row styles" }
                if ($r.contentRowCount -ne 3 -or (@($r.contentRowTypes | Where-Object { $_ -ne 'AutoSize' }).Count -gt 0)) { throw "${tag}: contentTable rows must be AutoSize" }
                $maxBtnRowH = [int][Math]::Ceiling(200 * [double]$r.dpiScale)
                if ([int]$r.rootRowHeights[1] -gt $maxBtnRowH -or $r.btnPanelHeight -gt $maxBtnRowH) { throw "${tag}: btnPanel height exploded" }
                if ($r.btnPanelDock -ne 'None' -or $r.btnPanelAnchor -notmatch 'Top' -or $r.btnPanelAnchor -notmatch 'Right') { throw "${tag}: unexpected btnPanel Dock/Anchor" }
                if ($r.lblTitleBottom -gt $r.lblActiveTop -or $r.lblActiveBottom -gt $r.lblHintTop -or $r.scrollHostBottom -gt $r.btnPanelTop) { throw "${tag}: label/panel overlap" }
                if ($r.lblHintHeight -lt $r.lblHintPrefHeight -or $r.lblActiveHeight -lt $r.lblActivePrefHeight) { throw "${tag}: label height < PreferredHeight" }
                if ($r.lblHintText -notlike 'Queued requests will present Click-1 approval*' -or $r.lblHintText -notmatch 'Closes automatically when the active task finishes or the queue clears\.') { throw "${tag}: lblHint copy mismatch" }
                if ($r.horizontalScrollVis -or ([int]$r.scrollHostDispSize.w -gt [int]$r.scrollHostClientSize.w)) { throw "${tag}: unexpected horizontal scroll overflow" }
                if (-not $r.btnDismissInBoundsPre -or -not $r.btnDismissInBoundsPost -or -not $r.btnPanelInBoundsPost -or -not $r.lblHintInScrollHostPost) { throw "${tag}: controls out of bounds" }
                if ($r.caseName -eq 'clamped_extreme') {
                    if (-not $r.scrollHostAutoScroll -or -not $r.verticalScrollVis) { throw "${tag}: expected scrollHost.AutoScroll on clamped_extreme" }
                    $maxAllowedH = [Math]::Max([int][Math]::Ceiling(240 * [double]$r.dpiScale), [int]([double]$r.workingAreaHeight * 0.75))
                    if ($r.clientSize.h -gt $maxAllowedH) { throw "${tag}: exceeded 75% working area cap" }
                    $maxDispH = [int]$r.contentPrefHeight + [int][Math]::Ceiling(50 * [double]$r.dpiScale)
                    if ([int]$r.scrollHostDispSize.h -gt $maxDispH) { throw "${tag}: scrollHost DisplayRectangle.Height exploded" }
                } else {
                    if ($r.scrollHostAutoScroll -or $r.verticalScrollVis) { throw "${tag}: unexpected AutoScroll on normal ReminderForm" }
                    if ($r.lblHintBottom -gt $r.scrollHostClientSize.h -or $r.btnPanelBottom -gt $r.rootClientSize.h) { throw "${tag}: label/btnPanel cropped" }
                }
            }
            $allSummaries += ("dpi=$dpiFlag(scale=$($recs[0].dpiScale))")
        }
        "Verified BuildReminderForm across $($allSummaries -join ', ') in consolidated STA probes"
    }

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsReminder'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsReminder.ps1' -JsonReport $JsonReport)
