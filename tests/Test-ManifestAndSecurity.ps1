<#
.SYNOPSIS
Areas 2 & 6: real runner manifest verification, SHA-256 parity, reparse-point & junction-safe
temp cleanup, Win32 pre-flight probing, raw-SID ACL security, hardened pipe SDDL,
unchecked uint32->int32 framing, and consolidated WinForms STA layout/countdown/theme probes.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = '',
    [switch]$SkipSla,
    [switch]$OnlySla
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force

$runnerPath = Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1'
$runnerCsPath = Join-Path $RepoRoot 'runner\RunnerNative.cs'
$helperPath = Join-Path $RepoRoot 'sidecars\broker\broker_helper.ps1'
$helperCsDir = Join-Path $RepoRoot 'sidecars\broker\helper'
$installerPath = Join-Path $RepoRoot 'Install-ElevationRunner.ps1'

$effectiveCacheDir = if (-not [string]::IsNullOrWhiteSpace($CacheDir)) { $CacheDir } else { $env:AE_TEST_CACHE_DIR }
if (-not $OnlySla) {
    if (-not [string]::IsNullOrWhiteSpace($effectiveCacheDir) -and (Test-Path -LiteralPath $effectiveCacheDir -PathType Container)) {
        $runnerSha16 = (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerCsPath))).Substring(0, 16)
        $runnerCachedDll = Join-Path $effectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
        if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
            try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
        }
    }
    . $runnerPath
    Initialize-RunnerNativeTypes
}
. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($effectiveCacheDir)) { $effectiveCacheDir } else { '' })

$script:NodeLaunchSpec = $null
function Get-NodeLaunchSpec {
    if ($null -eq $script:NodeLaunchSpec) {
        $ext = [System.IO.Path]::GetExtension($AgyNodePath).ToLowerInvariant()
        $spec = [pscustomobject]@{ FilePath = $AgyNodePath; Env = @{} }
        if ($ext -in @('.cmd', '.bat') -and [System.IO.File]::Exists($AgyNodePath)) {
            $cmdText = [System.IO.File]::ReadAllText($AgyNodePath)
            $envMap = @{}
            foreach ($m in [regex]::Matches($cmdText, '(?im)^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)=([^\r\n]*)')) {
                $envMap[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
            }
            $exeMatch = [regex]::Match($cmdText, '(?im)^\s*(?:"([^"]+\.exe)"|([^\s"]+\.exe))\s+%\*')
            if ($exeMatch.Success) {
                $candidate = if ($exeMatch.Groups[1].Success) { $exeMatch.Groups[1].Value } else { $exeMatch.Groups[2].Value }
                if ([System.IO.File]::Exists($candidate)) {
                    $spec = [pscustomobject]@{ FilePath = $candidate; Env = $envMap }
                }
            }
        }
        $script:NodeLaunchSpec = $spec
    }
    return $script:NodeLaunchSpec
}
function Invoke-NodeScript {
    param(
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [int]$TimeoutMs = 20000
    )
    $nl = Get-NodeLaunchSpec
    return Invoke-Child -FilePath $nl.FilePath -ArgumentList $ArgumentList -Env $nl.Env -TimeoutMs $TimeoutMs
}

$script:BgChildren = New-Object 'System.Collections.Generic.List[object]'
function Start-BgChild {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$RawArguments,
        [string]$PsFile,
        [string]$PsText,
        [string[]]$PsArgs = @(),
        [switch]$Sta,
        [hashtable]$Env,
        [string]$WorkingDirectory,
        [int]$TimeoutMs = 45000
    )
    $hasRaw = $PSBoundParameters.ContainsKey('RawArguments')
    $tempScript = $null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    if ($FilePath) {
        $psi.FileName = $FilePath
        $psi.Arguments = if ($hasRaw) { $RawArguments } else { Join-ArgLine $ArgumentList }
    }
    else {
        if ($PsText) {
            $tempScript = Join-Path ([System.IO.Path]::GetTempPath()) ('ae-bgchild-' + [Guid]::NewGuid().ToString('N') + '.ps1')
            [System.IO.File]::WriteAllText($tempScript, $PsText, $Utf8Bom)
            $PsFile = $tempScript
        }
        $psi.FileName = 'powershell.exe'
        $pre = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass')
        if ($Sta) { $pre += '-Sta' }
        $psi.Arguments = Join-ArgLine (@($pre) + @('-File', $PsFile) + @($PsArgs))
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    if ($Env) {
        foreach ($k in $Env.Keys) {
            if ($null -eq $Env[$k]) { $psi.EnvironmentVariables.Remove($k) }
            else { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
        }
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    $handle = [pscustomobject]@{
        Psi        = $psi
        Process    = $p
        OutTask    = $p.StandardOutput.ReadToEndAsync()
        ErrTask    = $p.StandardError.ReadToEndAsync()
        Stopwatch  = [System.Diagnostics.Stopwatch]::StartNew()
        TimeoutMs  = $TimeoutMs
        TempScript = $tempScript
        Collected  = $false
    }
    $script:BgChildren.Add($handle) | Out-Null
    return $handle
}

function Wait-BgChild {
    param([Parameter(Mandatory = $true)]$Handle)
    if ($Handle.Collected) { throw 'BgChild handle already collected' }
    $Handle.Collected = $true
    $null = $script:BgChildren.Remove($Handle)
    $p = $Handle.Process
    try {
        $remaining = [Math]::Max(100, $Handle.TimeoutMs - [int]$Handle.Stopwatch.ElapsedMilliseconds)
        if (-not $p.WaitForExit($remaining)) {
            $null = & taskkill.exe /F /T /PID $p.Id 2>&1
            try { $p.Kill() } catch {}
            $null = $p.WaitForExit(5000)
            $partial = if ($Handle.OutTask.Wait(2000)) { $Handle.OutTask.Result } else { '' }
            throw ("Background child timed out after {0} ms: {1} {2}`nstdout: {3}" -f $Handle.TimeoutMs, $Handle.Psi.FileName, $Handle.Psi.Arguments, $partial)
        }
        $p.WaitForExit()
        $Handle.Stopwatch.Stop()
        return [pscustomobject]@{
            ExitCode  = $p.ExitCode
            Stdout    = $Handle.OutTask.Result
            Stderr    = $Handle.ErrTask.Result
            ElapsedMs = $Handle.Stopwatch.ElapsedMilliseconds
        }
    }
    finally {
        try { $p.Dispose() } catch {}
        if ($Handle.TempScript) { Remove-Item -LiteralPath $Handle.TempScript -Force -ErrorAction SilentlyContinue }
    }
}

$tempRoot = Join-Path $env:TEMP ('ae-area26-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$junctionsToCleanup = New-Object 'System.Collections.Generic.List[string]'
$protectedDirs = New-Object 'System.Collections.Generic.List[string]'

function New-TestJunction {
    param([Parameter(Mandatory = $true)][string]$LinkPath, [Parameter(Mandatory = $true)][string]$TargetPath)
    $r = Invoke-Child -FilePath 'cmd.exe' -ArgumentList @('/c', 'mklink', '/J', $LinkPath, $TargetPath) -TimeoutMs 10000
    if ($r.ExitCode -ne 0) { throw "mklink /J failed: $($r.Stdout) $($r.Stderr)" }
    $junctionsToCleanup.Add($LinkPath) | Out-Null
}

function Remove-TestJunction {
    param([Parameter(Mandatory = $true)][string]$LinkPath)
    [System.IO.Directory]::Delete($LinkPath, $false)
    $null = $junctionsToCleanup.Remove($LinkPath)
}

function Set-ProtectedAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][array]$Rules,
        [bool]$IsFile = $false
    )
    $acl = if ($IsFile) {
        [System.IO.File]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
    } else {
        [System.IO.Directory]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
    }
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        $null = $acl.RemoveAccessRule($existing)
    }
    foreach ($ar in $Rules) { $acl.AddAccessRule($ar) }
    if ($IsFile) {
        [System.IO.File]::SetAccessControl($Path, $acl)
    } else {
        $protectedDirs.Add($Path) | Out-Null
        [System.IO.Directory]::SetAccessControl($Path, $acl)
    }
}

try {
    $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $adminSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $tempTrustedSids = @($currentUserSid) + $adminSids
    $expectedPipeSddl = 'D:P(D;;0x1f019f;;;NU)(A;;0x100000;;;OW)(A;;0x1f019f;;;SY)(A;;0x12019b;;;BA)'

    $script:SharedHelperExe = $null
    function Get-SharedHelperExe {
        if ($script:SharedHelperExe -and (Test-Path -LiteralPath $script:SharedHelperExe -PathType Leaf)) {
            return $script:SharedHelperExe
        }
        $sha16 = (Get-BrokerHelperSourceHash -HelperDir $helperCsDir).Sha16
        if (-not [string]::IsNullOrWhiteSpace($effectiveCacheDir)) {
            $preExe = Join-Path $effectiveCacheDir "AgentElevation.Helper.$sha16.exe"
            if (Test-Path -LiteralPath $preExe -PathType Leaf) {
                $script:SharedHelperExe = $preExe
                return $script:SharedHelperExe
            }
        }
        . $installerPath
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        $fallbackDir = Join-Path $tempRoot 'shared_exe_bin'
        Install-HardenedDirectory -Path $fallbackDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $script:SharedHelperExe = (Install-HelperExecutable -HelperDir $helperCsDir -DestDir $fallbackDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)).ExePath
        return $script:SharedHelperExe
    }

    $script:SharedHelperCacheDir = $null
    function Get-SharedHelperCacheDir {
        if ($script:SharedHelperCacheDir -and (Test-Path -LiteralPath $script:SharedHelperCacheDir -PathType Container)) {
            return $script:SharedHelperCacheDir
        }
        $sha16 = (Get-BrokerHelperSourceHash -HelperDir $helperCsDir).Sha16
        if (-not [string]::IsNullOrWhiteSpace($effectiveCacheDir)) {
            $preDll = Join-Path $effectiveCacheDir "AgentElevation.Helper.$sha16.dll"
            if (Test-Path -LiteralPath $preDll -PathType Leaf) {
                $script:SharedHelperCacheDir = $effectiveCacheDir
                return $script:SharedHelperCacheDir
            }
        }
        $localCache = Join-Path $tempRoot 'shared_helper_bin'
        $null = Build-BrokerHelperCache -CacheDir $localCache -HelperDir $helperCsDir
        $script:SharedHelperCacheDir = $localCache
        return $script:SharedHelperCacheDir
    }

    if (-not $OnlySla) {
    $script:BgA2T102 = $null
    $script:BgA2T105 = $null
    $script:BgA2Repo01 = $null
    $script:BgA6T207 = $null
    $script:BgA6Repo02 = $null
    $script:BgA6Repo08 = $null
    $script:BgA6T209AppDom = $null
    $script:BgStaProbes = $null

    function Start-BgA2T102 {
        if ($null -ne $script:BgA2T102) { return }
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
            $script:BgA2T102 = [pscustomobject]@{ MissingNode = $true; Handle = $null; Work = $null; ManifestPath = $null }
            return
        }
        $work = Join-Path $tempRoot 'space dir'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'node_frozen.json'
        $nodeScript = @"
import fs from 'node:fs';
import crypto from 'node:crypto';
const payload = {
  script: "Write-Output '状态/系统/目录/未知/小' # a & b < c > d 'e'",
  args: ['-DriverName', 'AIMtkRD'],
  workDir: $(($work | ConvertTo-Json)),
  encoding: 'auto'
};
const buf = Buffer.from(JSON.stringify(payload), 'utf8');
fs.writeFileSync($(($manifestPath | ConvertTo-Json)), buf);
process.stdout.write(crypto.createHash('sha256').update(buf).digest('hex'));
"@
        $nodeFile = Join-Path $tempRoot 'freeze.mjs'
        [System.IO.File]::WriteAllText($nodeFile, $nodeScript, $Utf8NoBom)
        $nl = Get-NodeLaunchSpec
        $h = Start-BgChild -FilePath $nl.FilePath -ArgumentList @($nodeFile) -Env $nl.Env -TimeoutMs 25000
        $script:BgA2T102 = [pscustomobject]@{ MissingNode = $false; Handle = $h; Work = $work; ManifestPath = $manifestPath }
    }

    function Start-BgA2T105 {
        if ($null -ne $script:BgA2T105) { return }
        $echoScript = Join-Path $tempRoot 'echo_args.ps1'
        [System.IO.File]::WriteAllText($echoScript, "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding(`$false)`r`nforeach (`$a in `$args) { [Console]::Out.WriteLine('ARG=' + `$a) }`r`n", $Utf8Bom)
        $testArgs = @('simple', '', 'C:\temp\space dir\', 'value with "quotes"', 'C:\path with spaces\and "quote"\')
        $escaped = [AgentElevation.RunnerNative]::BuildCommandLineArgs([string[]]$testArgs)
        $h = Start-BgChild -FilePath 'powershell.exe' -RawArguments "-NoProfile -ExecutionPolicy Bypass -File `"$echoScript`" $escaped" -TimeoutMs 30000
        $script:BgA2T105 = [pscustomobject]@{ Handle = $h; TestArgs = $testArgs }
    }

    function Start-BgA2Repo01 {
        if ($null -ne $script:BgA2Repo01) { return }
        $dummyMf = Join-Path $tempRoot 'dummy_manifest.json'
        [System.IO.File]::WriteAllText($dummyMf, '{"script":"Write-Host SHOULD_NOT_RUN","args":[],"workDir":"C:\\Windows","encoding":"auto"}', $Utf8NoBom)
        $dummySha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($dummyMf))
        $script:BgA2Repo01 = Start-BgChild -PsFile $runnerPath -PsArgs @(
            '-PipeName', 'ag-elev-00000000000000000000000000000000',
            '-CallerPid', [string]$PID,
            '-CallerStart', '1',
            '-ManifestFile', $dummyMf,
            '-ManifestSha256', $dummySha
        ) -TimeoutMs 30000
    }

    $staProbePs1 = Join-Path $tempRoot 'sta_ui_probe.ps1'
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
$minPreviewScaled = [int][Math]::Ceiling(140 * $dpiScale)

function New-StubEngine {
    New-BrokerEngine `
        -PreflightResult ([AgentElevation.PreflightResult]::Pass('STA probe')) `
        -UacExitCode 1223
}

function Get-AllDescendants([System.Windows.Forms.Control]$Root) {
    $list = New-Object 'System.Collections.Generic.List[System.Windows.Forms.Control]'
    foreach ($ch in $Root.Controls) {
        $list.Add($ch)
        foreach ($sub in (Get-AllDescendants $ch)) { $list.Add($sub) }
    }
    return $list
}

function Get-ClientBoundsInForm([System.Windows.Forms.Form]$Form, [System.Windows.Forms.Control]$Ctrl) {
    $scr = $Ctrl.Parent.RectangleToScreen($Ctrl.Bounds)
    $cli = $Form.RectangleToClient($scr)
    [ordered]@{ x = $cli.X; y = $cli.Y; w = $cli.Width; h = $cli.Height; top = $cli.Top; bottom = $cli.Bottom; right = $cli.Right }
}

function Assert-ColorHex([System.Drawing.Color]$Actual, [string]$ExpectedHex, [string]$Label, [bool]$CheckAlpha = $true) {
    $hex = ('#{0:X2}{1:X2}{2:X2}' -f $Actual.R, $Actual.G, $Actual.B)
    if ($hex -ne $ExpectedHex) { throw "${Label}: expected $ExpectedHex, got $hex" }
    if ($CheckAlpha -and $Actual.A -ne 255) { throw "${Label}: expected alpha 255, got $($Actual.A)" }
}

function Assert-ColorEq([System.Drawing.Color]$Actual, [System.Drawing.Color]$Expected, [string]$Label) {
    if ($Actual.ToArgb() -ne $Expected.ToArgb()) {
        throw "${Label}: expected $($Expected.Name), got $($Actual.Name)"
    }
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

# Subcase 1: ReminderForm layout (runs in both dpiAware=0 and dpiAware=1)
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

# Subcase 2: Click1Form layout (runs in both dpiAware=0 and dpiAware=1)
Run-SubCase 'click1Layout' {
    $parsedDict = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    $parsedDict['requestId'] = 'req-parse-check'; $parsedDict['reason'] = 'Parsed reason check'
    $parsedCheck = [AgentElevation.BrokerEngine]::ParseRequestData($parsedDict)
    if ($parsedCheck.Reason -ne 'Parsed reason check') { throw "ParseRequestData failed: $($parsedCheck.Reason)" }

    $newReq = {
        param($id, $reason, $preview, $trunc)
        $r = New-Object AgentElevation.BrokerRequestData
        $r.RequestId = $id; $r.Reason = $reason; $r.WorkDir = 'C:\Workspace\Antigravity-ElevatedExecution'
        $r.Args = @('-NoProfile', '-ExecutionPolicy', 'Bypass'); $r.HasTargetMeta = $true
        $r.TargetPath = 'C:\Windows\System32\cmd.exe'; $r.TargetSubsystem = 'CUI'; $r.TargetPublisher = 'Microsoft Windows'
        $r.ManifestSha256 = '0123456789abcdef' * 4; $r.Click1TimeoutSeconds = 0; $r.ScriptTruncated = $trunc; $r.ScriptPreview = $preview
        $r
    }
    $extremeReason = (1..30 | ForEach-Object { "Reason line $_`: Testing topScrollHost overflow containment while preserving preview >= S(140)." }) -join "`n"
    $cases = @(
        @{ Name = 'short'; Req = (& $newReq 'req-s' 'Short elevation reason' 'Write-Output "short"' $false) },
        @{ Name = 'long_multiline'; Req = (& $newReq 'req-l' "Multi-line -Reason banner at 144 DPI.`nLine 2: C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1" ("1..40 | % { `"Line `$_`" }") $true) },
        @{ Name = 'extreme_scroll'; Req = (& $newReq 'req-e' $extremeReason 'Write-Output "extreme"' $false) }
    )
    $lightTheme = [AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Light)
    $records = @()
    foreach ($c in $cases) {
        $engine = New-StubEngine
        $form = $engine.BuildClick1Form($c.Req, $lightTheme)
        $handleBeforeShow = $form.IsHandleCreated
        $measure = {
            param([string]$Phase)
            $form.PerformLayout(); [System.Windows.Forms.Application]::DoEvents()
            $all = Get-AllDescendants $form
            $topHost = @($all | Where-Object { $_.Name -eq 'topScrollHost' })[0]
            $banner = @($all | Where-Object { $_.Name -eq 'reasonBanner' })[0]
            $accent = @($all | Where-Object { $_.Name -eq 'reasonAccent' })[0]
            $content = @($all | Where-Object { $_.Name -eq 'reasonContent' })[0]
            $lblReason = @($all | Where-Object { $_.Name -eq 'lblReason' -and $_.Text -eq $c.Req.Reason })[0]
            $metaPanel = @($all | Where-Object { $_.Name -eq 'metaPanel' })[0]
            $lblPreviewHdr = @($all | Where-Object { $_.Name -eq 'lblPreviewHdr' })[0]
            $txtPreview = @($all | Where-Object { $_.Name -eq 'txtPreview' })[0]
            $btnDeny = @($all | Where-Object { $_.Name -eq 'btnDeny' })[0]
            $btnProceed = @($all | Where-Object { $_.Name -eq 'btnProceed' })[0]
            $reasonPref = $lblReason.GetPreferredSize((New-Object System.Drawing.Size($lblReason.MaximumSize.Width, 0)))
            $hdrConstraintW = if ($lblPreviewHdr.MaximumSize.Width -gt 0) { $lblPreviewHdr.MaximumSize.Width } else { 0 }
            $previewHdrPref = $lblPreviewHdr.GetPreferredSize((New-Object System.Drawing.Size($hdrConstraintW, 0)))
            [ordered]@{
                phase = $Phase; clientSize = @{ w = $form.ClientSize.Width; h = $form.ClientSize.Height }
                topScrollAutoScroll = $topHost.AutoScroll; reasonMaxW = $lblReason.MaximumSize.Width
                reasonBold = $lblReason.Font.Bold; reasonPt = [double]$lblReason.Font.SizeInPoints
                reasonHeight = $lblReason.Height; reasonPrefHeight = $reasonPref.Height
                previewHdrText = $lblPreviewHdr.Text; previewHdrMaxW = $lblPreviewHdr.MaximumSize.Width
                previewHdrHeight = $lblPreviewHdr.Height; previewHdrPrefHeight = $previewHdrPref.Height
                previewHdrRect = Get-ClientBoundsInForm $form $lblPreviewHdr
                accentColorHex = ('#{0:X2}{1:X2}{2:X2}' -f $accent.BackColor.R, $accent.BackColor.G, $accent.BackColor.B)
                contentBgHex = ('#{0:X2}{1:X2}{2:X2}' -f $content.BackColor.R, $content.BackColor.G, $content.BackColor.B)
                hasLegacyReasonRow = (@($metaPanel.Controls | Where-Object { $_ -is [System.Windows.Forms.Label] -and $_.Text -eq 'Reason:' }).Count -gt 0)
                topHostRect = Get-ClientBoundsInForm $form $topHost; bannerRect = Get-ClientBoundsInForm $form $banner
                metaRect = Get-ClientBoundsInForm $form $metaPanel; previewRect = Get-ClientBoundsInForm $form $txtPreview
                denyRect = Get-ClientBoundsInForm $form $btnDeny; proceedRect = Get-ClientBoundsInForm $form $btnProceed
            }
        }
        $script:initSnap = $null; $script:minSnap = $null
        Invoke-ModalShown $form 20000 {
            $script:initSnap = & $measure 'initial'
            $form.Size = $form.MinimumSize
            $script:minSnap = & $measure 'resized_min'
        }
        $records += [ordered]@{
            caseName = $c.Name; dpiScale = $dpiScale; minPreviewScaled = $minPreviewScaled
            handleBeforeShow = $handleBeforeShow; autoScaleMode = $form.AutoScaleMode.ToString()
            initial = $script:initSnap; resized = $script:minSnap
        }
    }
    $records
}

if ($DpiAware -eq 0) {
    # Subcase 3: Theme forms (Dark/Light/HighContrast styling, Flat buttons, disabled Paint contrast, 1px wrapper, HandleCreated)
    Run-SubCase 'themeForms' {
        $engine = New-StubEngine
        $reqSigned = New-Object AgentElevation.BrokerRequestData
        $reqSigned.RequestId = 'req-theme-s'; $reqSigned.Reason = 'Verify modal styling'; $reqSigned.WorkDir = 'C:\Windows\System32'
        $reqSigned.Args = @('-NoProfile'); $reqSigned.HasTargetMeta = $true; $reqSigned.TargetPath = 'C:\Windows\System32\cmd.exe'
        $reqSigned.TargetSubsystem = 'CUI'; $reqSigned.TargetPublisher = 'Microsoft Windows'; $reqSigned.ManifestSha256 = '0123456789abcdef' * 4
        $reqSigned.Click1TimeoutSeconds = 0; $reqSigned.ScriptPreview = "Write-Output 'hello'"

        $reqUnsigned = New-Object AgentElevation.BrokerRequestData
        $reqUnsigned.RequestId = 'req-theme-u'; $reqUnsigned.Reason = 'Unsigned test'; $reqUnsigned.WorkDir = 'C:\Windows\System32'
        $reqUnsigned.HasTargetMeta = $true; $reqUnsigned.TargetPath = 'C:\Tools\unsigned.exe'; $reqUnsigned.TargetSubsystem = 'CUI'
        $reqUnsigned.TargetPublisher = ''; $reqUnsigned.ManifestSha256 = 'fedcba9876543210' * 4; $reqUnsigned.Click1TimeoutSeconds = 0; $reqUnsigned.ScriptPreview = '1'

        $themeSpecs = @(
            @{ Name = 'DarkFallback'; Theme = ([AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Dark)); ExpectedAccent = '#4CC2FF' },
            @{ Name = 'DarkCustom'; Theme = ([AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Dark, [System.Drawing.Color]::FromArgb(0, 120, 212))); ExpectedAccent = '#0078D4' },
            @{ Name = 'Light'; Theme = ([AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Light)); ExpectedAccent = '#007ACC' },
            @{ Name = 'HighContrast'; Theme = ([AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::HighContrast)); ExpectedAccent = '' }
        )
        foreach ($spec in $themeSpecs) {
            $t = $spec.Theme
            $f1 = $engine.BuildClick1Form($reqSigned, $t)
            try {
                if ($f1.IsHandleCreated) { throw "$($spec.Name) Click1Form created handle prematurely" }
                $all1 = Get-AllDescendants $f1
                $topHost = @($all1 | Where-Object { $_.Name -eq 'topScrollHost' })[0]
                $reasonAccent = @($all1 | Where-Object { $_.Name -eq 'reasonAccent' })[0]
                $reasonContent = @($all1 | Where-Object { $_.Name -eq 'reasonContent' })[0]
                $lblCaption = @($all1 | Where-Object { $_.Name -eq 'lblReasonCaption' })[0]
                $lblReason = @($all1 | Where-Object { $_.Name -eq 'lblReason' })[0]
                $previewWrapper = @($all1 | Where-Object { $_.Name -eq 'previewWrapper' })[0]
                $txtPreview = @($all1 | Where-Object { $_.Name -eq 'txtPreview' })[0]
                $lblBadge = @($all1 | Where-Object { $_.Name -eq 'metaVal_2' })[0]
                $btnDeny = @($all1 | Where-Object { $_.Name -eq 'btnDeny' })[0]
                $btnProceed = @($all1 | Where-Object { $_.Name -eq 'btnProceed' })[0]

                if ($txtPreview.Parent -ne $previewWrapper -or $previewWrapper.Padding.Left -ne 1 -or $txtPreview.BorderStyle -ne [System.Windows.Forms.BorderStyle]::None) {
                    throw "$($spec.Name): 1px previewWrapper contract violated"
                }
                if ($t.IsDark) {
                    Assert-ColorHex $f1.BackColor '#202020' "$($spec.Name) BackColor" $false
                    Assert-ColorHex $txtPreview.BackColor '#1A1A1A' "$($spec.Name) txtPreview BackColor" $false
                    Assert-ColorHex $previewWrapper.BackColor '#3F3F46' "$($spec.Name) previewWrapper" $false
                    Assert-ColorHex $reasonAccent.BackColor $spec.ExpectedAccent "$($spec.Name) reasonAccent" $false
                    Assert-ColorHex $reasonContent.BackColor '#1D2733' "$($spec.Name) reasonContent" $false
                    Assert-ColorHex $lblCaption.ForeColor '#60CDFF' "$($spec.Name) lblReasonCaption" $false
                    Assert-ColorHex $lblBadge.ForeColor '#4ADE80' "$($spec.Name) signed badge" $false
                    foreach ($b in @($btnDeny, $btnProceed)) {
                        if ($b.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Flat -or $b.UseVisualStyleBackColor -or $b.FlatAppearance.BorderSize -ne 1) {
                            throw "$($spec.Name) $($b.Name) Flat button contract violated"
                        }
                        Assert-ColorHex $b.BackColor '#2D2D30' "$($spec.Name) $($b.Name) BackColor" $false
                        Assert-ColorHex $b.FlatAppearance.BorderColor '#48484D' "$($spec.Name) $($b.Name) BorderColor" $false
                        Assert-ColorHex $b.FlatAppearance.MouseOverBackColor '#3E3E42' "$($spec.Name) $($b.Name) Hover" $false
                        Assert-ColorHex $b.FlatAppearance.MouseDownBackColor '#505055' "$($spec.Name) $($b.Name) Down" $false
                    }
                    $f1.CreateControl()
                    $bmp = New-Object System.Drawing.Bitmap($btnProceed.Width, $btnProceed.Height)
                    try {
                        $btnProceed.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $btnProceed.Width, $btnProceed.Height)))
                        $maxLum = 0
                        for ($y = 2; $y -lt ($bmp.Height - 2); $y++) {
                            for ($x = 2; $x -lt ($bmp.Width - 2); $x++) {
                                $px = $bmp.GetPixel($x, $y)
                                $lum = [Math]::Max($px.R, [Math]::Max($px.G, $px.B))
                                if ($lum -gt $maxLum) { $maxLum = $lum }
                            }
                        }
                        if ($maxLum -lt 120) { throw "$($spec.Name): disabled btnProceed unreadable ($maxLum < 120)" }
                    } finally { $bmp.Dispose() }
                } elseif ($t.IsHighContrast) {
                    Assert-ColorEq $f1.BackColor ([System.Drawing.SystemColors]::Control) 'HC BackColor'
                    Assert-ColorEq $txtPreview.BackColor ([System.Drawing.SystemColors]::Window) 'HC txtPreview'
                    Assert-ColorEq $reasonAccent.BackColor ([System.Drawing.SystemColors]::Highlight) 'HC accent'
                    Assert-ColorEq $lblBadge.ForeColor ([System.Drawing.SystemColors]::ControlText) 'HC badge'
                    foreach ($b in @($btnDeny, $btnProceed)) { if ($b.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Standard) { throw 'HC button must stay Standard' } }
                } else {
                    Assert-ColorHex $reasonAccent.BackColor '#007ACC' 'Light accent' $false
                    Assert-ColorHex $reasonContent.BackColor '#F0F6FC' 'Light content' $false
                    Assert-ColorEq $lblBadge.ForeColor ([System.Drawing.Color]::DarkGreen) 'Light signed badge'
                    foreach ($b in @($btnDeny, $btnProceed)) { if ($b.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Standard) { throw 'Light button must stay Standard' } }
                }
                $f1.CreateControl(); $null = $f1.Handle; $null = $topHost.Handle; $null = $txtPreview.Handle
                if (-not $f1.IsHandleCreated -or -not $topHost.IsHandleCreated -or -not $txtPreview.IsHandleCreated) { throw "$($spec.Name) handles not created" }
            } finally { $f1.Dispose() }

            $fUns = $engine.BuildClick1Form($reqUnsigned, $t)
            try {
                $lblBadgeU = @((Get-AllDescendants $fUns) | Where-Object { $_.Name -eq 'metaVal_2' })[0]
                if ($t.IsDark) { Assert-ColorHex $lblBadgeU.ForeColor '#FBBF24' "$($spec.Name) unsigned badge" $false }
                elseif ($t.IsHighContrast) { Assert-ColorEq $lblBadgeU.ForeColor ([System.Drawing.SystemColors]::ControlText) 'HC unsigned badge' }
                else { Assert-ColorEq $lblBadgeU.ForeColor ([System.Drawing.Color]::DarkGoldenrod) 'Light unsigned badge' }
            } finally { $fUns.Dispose() }

            $rf = $engine.BuildReminderForm('Active task summary', 2, $t)
            try {
                if ($rf.IsHandleCreated) { throw "$($spec.Name) ReminderForm created handle prematurely" }
                $allR = Get-AllDescendants $rf
                $scrollHost = @($allR | Where-Object { $_.Name -eq 'scrollHost' })[0]
                $btnDismiss = @($allR | Where-Object { $_.Name -eq 'btnDismiss' })[0]
                if ($t.IsDark) {
                    Assert-ColorHex $rf.BackColor '#202020' "$($spec.Name) Reminder BackColor" $false
                    if ($btnDismiss.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Flat) { throw "$($spec.Name) btnDismiss expected Flat" }
                } elseif ($t.IsHighContrast) {
                    Assert-ColorEq $rf.BackColor ([System.Drawing.SystemColors]::Control) 'HC Reminder BackColor'
                    if ($btnDismiss.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Standard) { throw 'HC btnDismiss expected Standard' }
                } else {
                    if ($btnDismiss.FlatStyle -ne [System.Windows.Forms.FlatStyle]::Standard) { throw 'Light btnDismiss expected Standard' }
                }
                $rf.CreateControl(); $null = $rf.Handle; $null = $scrollHost.Handle
                if (-not $rf.IsHandleCreated -or -not $scrollHost.IsHandleCreated) { throw "$($spec.Name) ReminderForm handles not created" }
            } finally { $rf.Dispose() }
        }
        'THEME_FORMS_OK'
    }
} else {
    # Subcase 5 (dpiAware=1): Click1Form click1DeadlineAt & UTC countdown
    Run-SubCase 'click1Countdown' {
        $engine0 = New-StubEngine
        $req0 = New-Object AgentElevation.BrokerRequestData
        $req0.RequestId = 'req-countdown-0'; $req0.Reason = 'Zero timeout check'; $req0.WorkDir = 'C:\Windows'
        $req0.ManifestSha256 = '0123456789abcdef' * 4; $req0.Click1TimeoutSeconds = 0; $req0.ScriptPreview = 'Write-Output 0'
        $form0 = $engine0.BuildClick1Form($req0)
        $lblCd0 = @((Get-AllDescendants $form0) | Where-Object { $_.Name -eq 'lblCountdown' })[0]
        $initCd0 = $lblCd0.Text
        $script:shownCd0 = $null
        Invoke-ModalShown $form0 12000 { $script:shownCd0 = $lblCd0.Text }

        $engine2 = New-StubEngine
        $req2 = New-Object AgentElevation.BrokerRequestData
        $req2.RequestId = 'req-countdown-2s'; $req2.Reason = '2s UTC countdown check'; $req2.WorkDir = 'C:\Windows'
        $req2.ManifestSha256 = 'fedcba9876543210' * 4; $req2.Click1TimeoutSeconds = 2; $req2.ScriptPreview = 'Write-Output 2'
        $form2 = $engine2.BuildClick1Form($req2)
        $lblCd2 = @((Get-AllDescendants $form2) | Where-Object { $_.Name -eq 'lblCountdown' })[0]
        $initCd2 = $lblCd2.Text
        $texts = New-Object 'System.Collections.Generic.List[string]'
        $texts.Add($initCd2) | Out-Null
        $lblCd2.Add_TextChanged({ $texts.Add($lblCd2.Text) | Out-Null })

        Start-Sleep -Milliseconds 1200
        $script:afterShownUtcMs = 0L
        $beforeShowUtcMs = [AgentElevation.BrokerEngine]::GetUtcNowMs()
        Invoke-ModalShown $form2 12000 { $script:afterShownUtcMs = [AgentElevation.BrokerEngine]::GetUtcNowMs() } -AutoClose:$false
        $afterTimeoutUtcMs = [AgentElevation.BrokerEngine]::GetUtcNowMs()

        [ordered]@{
            initCd0 = $initCd0; shownCd0 = $script:shownCd0; initCd2 = $initCd2
            beforeShowUtcMs = $beforeShowUtcMs; afterShownUtcMs = $script:afterShownUtcMs
            afterTimeoutUtcMs = $afterTimeoutUtcMs; countdownTexts = @($texts)
        }
    }
}

[System.IO.File]::WriteAllText($OutJsonPath, ($subResults | ConvertTo-Json -Depth 9), (New-Object System.Text.UTF8Encoding($false)))
'@
    $script:StaProbes = @{}
    function Start-StaProbesAsync {
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 2) { return }
        if (-not (Test-Path -LiteralPath $staProbePs1 -PathType Leaf)) {
            [System.IO.File]::WriteAllText($staProbePs1, $staProbeCode, $Utf8Bom)
        }
        $staCache = Get-SharedHelperCacheDir
        $out0 = Join-Path $tempRoot 'sta_probe_0.json'
        $out1 = Join-Path $tempRoot 'sta_probe_1.json'
        $h0 = Start-BgChild -PsFile $staProbePs1 -PsArgs @('-HelperPath', $helperPath, '-OutJsonPath', $out0, '-DpiAware', '0', '-CacheDir', $staCache) -Sta -TimeoutMs 60000
        $h1 = Start-BgChild -PsFile $staProbePs1 -PsArgs @('-HelperPath', $helperPath, '-OutJsonPath', $out1, '-DpiAware', '1', '-CacheDir', $staCache) -Sta -TimeoutMs 60000
        $script:BgStaProbes = @(
            [pscustomobject]@{ Flag = 0; OutJson = $out0; Handle = $h0 },
            [pscustomobject]@{ Flag = 1; OutJson = $out1; Handle = $h1 }
        )
    }

    function Start-BgA6Repo02 {
        if ($null -ne $script:BgA6Repo02) { return }
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) { throw "agy-node.cmd not found at $AgyNodePath" }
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
    const killTimer = setTimeout(() => { try { child.kill(); } catch {} reject(new Error(`${mode} TIMEOUT stderr=${stderrText}`)); }, 20000);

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
        $visCache = Get-SharedHelperCacheDir
        $nl = Get-NodeLaunchSpec
        $script:BgA6Repo02 = Start-BgChild -FilePath $nl.FilePath -ArgumentList @($driverMjs, $probePs1, $helperPath, $probeCsFile, $visCache) -Env $nl.Env -TimeoutMs 30000
    }

    function Start-BgA6Repo08 {
        if ($null -ne $script:BgA6Repo08) { return }
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) { throw "agy-node.cmd not found at $AgyNodePath" }
        $helperExe = Get-SharedHelperExe
        $probeWinDll = Join-Path $tempRoot 'WinVisCheck.dll'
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
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong32(IntPtr hWnd, int n);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int n);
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
        $cpVis = New-Object System.CodeDom.Compiler.CompilerParameters
        $cpVis.GenerateInMemory = $false
        $cpVis.OutputAssembly = $probeWinDll
        [void]$cpVis.ReferencedAssemblies.Add('System.dll')
        $provVis = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $crVis = $provVis.CompileAssemblyFromSource($cpVis, [string[]]@($probeWinCsCode))
            if ($crVis.Errors.HasErrors) { throw "WinVisCheck compile failed: $($crVis.Errors[0].ErrorText)" }
        } finally { $provVis.Dispose() }

        $probeWinCode = @'
param([Parameter(Mandatory = $true)][int]$TargetPid, [Parameter(Mandatory = $true)][string]$DllPath)
$null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($DllPath))
Write-Output ([WinVisCheck]::FindReminderWindow([uint32]$TargetPid))
'@
        [System.IO.File]::WriteAllText($probeWinPs, $probeWinCode, $Utf8Bom)

        $driverMjs = Join-Path $tempRoot 'exe_vis_driver.mjs'
        $driverJs = @'
import { spawn, execFileSync } from 'node:child_process';
const [exePath, probeWinPs, probeWinDll] = process.argv.slice(2);
const child = spawn(exePath, ['--interactive'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
let buf = '', stderrText = '', outcome = null;
const timer = setTimeout(() => { try { child.kill(); } catch {} console.error('TIMEOUT stderr=' + stderrText); process.exit(2); }, 20000);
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
      const probeOut = execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', probeWinPs, '-TargetPid', String(child.pid), '-DllPath', probeWinDll], { encoding: 'utf8', windowsHide: true }).trim();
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
        $nl = Get-NodeLaunchSpec
        $script:BgA6Repo08 = Start-BgChild -FilePath $nl.FilePath -ArgumentList @($driverMjs, $helperExe, $probeWinPs, $probeWinDll) -Env $nl.Env -TimeoutMs 30000
    }

    function Start-BgA6T207 {
        if ($null -ne $script:BgA6T207) { return }
        $cacheDir = Join-Path $tempRoot 'helper_cache'
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        $staleHelperDll = Join-Path $cacheDir 'AgentElevation.Helper.0000000000000000.dll'
        [System.IO.File]::WriteAllBytes($staleHelperDll, [byte[]](0x4D, 0x5A))
        $raceDir = Join-Path $tempRoot 'race_cache'
        $bHandle = Start-BgChild -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $cacheDir) -TimeoutMs 30000
        $r1Handle = Start-BgChild -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $r2Handle = Start-BgChild -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $script:BgA6T207 = [pscustomobject]@{
            CacheDir       = $cacheDir
            StaleHelperDll = $staleHelperDll
            RaceDir        = $raceDir
            BuildHandle    = $bHandle
            RaceHandles    = @(
                @{ Label = 'r1'; Handle = $r1Handle },
                @{ Label = 'r2'; Handle = $r2Handle }
            )
        }
    }

    function Start-BgA6T209AppDom {
        if ($null -ne $script:BgA6T209AppDom) { return }
        $pfExe = Get-SharedHelperExe
        $adDir = Join-Path $tempRoot 'appdom_chk'
        New-Item -ItemType Directory -Path $adDir -Force | Out-Null
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Set-ProtectedAcl -Path $adDir -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $adRun = Join-Path $adDir 'Invoke-ElevatedRunner.ps1'
        $adCs = Join-Path $adDir 'RunnerNative.cs'
        $adMf = Join-Path $adDir 'runner.json'
        [System.IO.File]::WriteAllText($adRun, "# runner v2`r`n", $Utf8Bom)
        [System.IO.File]::WriteAllText($adCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
        $adRs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($adRun))
        $adCss = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($adCs))
        [System.IO.File]::WriteAllText($adMf, "{`"protocol`":2,`"runnerSha256`":`"$adRs`",`"nativeSha256`":`"$adCss`"}", $Utf8NoBom)
        $appDomPs = @"
`$asm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes('$($pfExe -replace "'", "''")'))
`$pfType = `$asm.GetType('AgentElevation.PreflightNative', `$true)
`$r = `$pfType.GetMethod('Check', [type[]]@([string])).Invoke(`$null, @('$($adRun -replace "'", "''")'))
`$loaded = @([AppDomain]::CurrentDomain.GetAssemblies() | ForEach-Object { `$_.GetName().Name })
Write-Output ('OK=' + `$r.Ok + '|CODE=' + `$r.Code + '|WEBEXT=' + (`$loaded -contains 'System.Web.Extensions'))
"@
        $script:BgA6T209AppDom = Start-BgChild -PsText $appDomPs -TimeoutMs 25000
    }

    # Wave 1 background launch: lightweight non-compiling probes (STA 0/1, A2-T1-02, A2-T1-05, A2-REPO-01)
    Start-StaProbesAsync
    Start-BgA2T102
    Start-BgA2T105
    Start-BgA2Repo01

    # ==================== AREA 2: MANIFEST, SHA-256 & RUNNER SECURITY ====================

    Invoke-TestCase -Id 'A2-T1-01' -Name 'Real Read-VerifiedManifest verifies 64-hex SHA-256 and parses manifest fields' -Body {
        $work = Join-Path $tempRoot 'work_t1'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'manifest_t1.json'
        $obj = [ordered]@{
            script   = "Write-Output 'ok'`nexit 0"
            args     = @('-Name', 'AIMtkRD')
            workDir  = $work
            encoding = 'auto'
        }
        [System.IO.File]::WriteAllText($manifestPath, ($obj | ConvertTo-Json -Compress), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($manifestPath))
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $sha
        if ($v.Encoding -ne 'auto' -or $v.Args.Count -ne 2 -or $v.Args[1] -cne 'AIMtkRD' -or $v.Sha256 -cne $sha) {
            throw "Unexpected verified manifest: $($v | ConvertTo-Json -Compress)"
        }
        "Verified 64-hex SHA-256 via Read-VerifiedManifest: $sha"
    }

    Invoke-TestCase -Id 'A2-T1-02' -Name 'Node vs PS 5.1 SHA-256 parity on zh-CN and HTML/shell chars via Read-VerifiedManifest' -Body {
        Start-BgA2T102
        if ($script:BgA2T102.MissingNode) { throw "agy-node.cmd not found at $AgyNodePath" }
        $manifestPath = $script:BgA2T102.ManifestPath
        $nr = Wait-BgChild $script:BgA2T102.Handle
        $nodeSha = $nr.Stdout.Trim()
        if ($nr.ExitCode -ne 0 -or $nodeSha -notmatch '^[0-9a-f]{64}$') {
            throw "Node hash script failed: exit=$($nr.ExitCode) out=$nodeSha err=$($nr.Stderr)"
        }
        $psSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($manifestPath))
        if ($nodeSha -cne $psSha) { throw "Cross-runtime SHA-256 mismatch: Node=$nodeSha PS51=$psSha" }
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $psSha
        if ($v.Script -notmatch 'a & b < c > d') { throw 'Special characters corrupted' }
        "Exact Node == PS51 SHA-256 parity: $psSha"
    }

    Invoke-TestCase -Id 'A2-T1-03' -Name 'Case-insensitive hex SHA-256 verification in Read-VerifiedManifest' -Body {
        $work = Join-Path $tempRoot 'work_case'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'manifest_case.json'
        [System.IO.File]::WriteAllText($manifestPath, ('{"script":"exit 0","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $bytes = [System.IO.File]::ReadAllBytes($manifestPath)
        $shaUpper = (Get-Sha256Hex $bytes).ToUpperInvariant()
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $shaUpper
        if ($v.Sha256 -cne $shaUpper.ToLowerInvariant()) { throw 'Hash mismatch' }
        "Accepted uppercase hex hash ($($bytes.Length) bytes)"
    }

    Invoke-TestCase -Id 'A2-T1-04' -Name 'BOM-less UTF-8 ScriptFile -> Read-VerifiedManifest -> Write-VerbatimScriptFile preserves #requires, param(), and zh-CN' -Body {
        $srcFile = Join-Path $tempRoot 'input_nobom.ps1'
        $scriptBody = "#requires -Version 5.1`r`nparam([string]`$Name = 'default')`r`nWrite-Output `"状态/系统/目录/未知/小:`$Name`"`r`n"
        [System.IO.File]::WriteAllText($srcFile, $scriptBody, $Utf8NoBom)
        if (Test-HasBom ([System.IO.File]::ReadAllBytes($srcFile))) { throw 'Fixture must be BOM-less' }

        $readText = [System.IO.File]::ReadAllText($srcFile, $Utf8Strict)
        $work = Join-Path $tempRoot 'work_sf'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $stagedJson = Join-Path $tempRoot 'staged_sf.json'
        [System.IO.File]::WriteAllText($stagedJson, ('{"script":' + ($readText | ConvertTo-Json) + ',"args":["-Name","测试"],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($stagedJson))

        $verified = Read-VerifiedManifest -ManifestFile $stagedJson -ManifestSha256 $sha
        $runnerScript = Join-Path $tempRoot 'script.ps1'
        $null = Write-VerbatimScriptFile -ScriptText $verified.Script -DestPath $runnerScript

        $outBytes = [System.IO.File]::ReadAllBytes($runnerScript)
        if (-not (Test-HasBom $outBytes)) { throw 'Output script.ps1 missing UTF-8 BOM' }
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($runnerScript, [ref]$tokens, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) { throw "Parse error on output script.ps1: $($errs[0].Message)" }
        if ($ast.ScriptRequirements.RequiredPSVersion.Major -ne 5) { throw 'Lost #requires -Version 5.1' }
        if ($ast.ParamBlock.Extent.StartLineNumber -ne 2) { throw "Expected param() on line 2, got $($ast.ParamBlock.Extent.StartLineNumber)" }
        'BOM-less zh-CN ScriptFile preserved #requires L1 + param() L2 with UTF-8 BOM output'
    }

    Invoke-TestCase -Id 'A2-T2-01' -Name 'Real Read-VerifiedManifest rejects single-byte tamper (SHA256_MISMATCH) across all fields' -Body {
        $work = Join-Path $tempRoot 'work_tamper'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $origJson = ([ordered]@{ script = 'Write-Output "ALPHA"'; args = @('arg1'); workDir = $work; encoding = 'auto' }) | ConvertTo-Json -Compress
        $origBytes = $Utf8NoBom.GetBytes($origJson)
        $origSha = Get-Sha256Hex $origBytes

        $tamperTargets = @('ALPHA', 'arg1', 'work_tamper', 'auto')
        foreach ($needle in $tamperTargets) {
            $idx = $origJson.IndexOf($needle)
            if ($idx -lt 0) { throw "Missing needle $needle" }
            $mutBytes = [byte[]]$origBytes.Clone()
            $mutBytes[$idx] = [byte]([int]$mutBytes[$idx] -bxor 0x01)
            $tf = Join-Path $tempRoot "tamper_$needle.json"
            [System.IO.File]::WriteAllBytes($tf, $mutBytes)
            $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $tf -ManifestSha256 $origSha } -Pattern '^SHA256_MISMATCH:' -Because "tamper $needle"
        }
        "Rejected single-byte tamper in all $($tamperTargets.Count) manifest fields"
    }

    Invoke-TestCase -Id 'A2-T2-02' -Name 'Real Read-VerifiedManifest 10 MB size cap BVA (10485760 accepted vs 10485761 rejected)' -Body {
        $work = Join-Path $tempRoot 'work_bva'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $cap = 10 * 1024 * 1024
        $prefix = '{"script":"'
        $suffix = '","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'
        $padLen = $cap - ($Utf8NoBom.GetByteCount($prefix) + $Utf8NoBom.GetByteCount($suffix))

        $exactFile = Join-Path $tempRoot 'exact_10mb.json'
        [System.IO.File]::WriteAllText($exactFile, ($prefix + ('a' * $padLen) + $suffix), $Utf8NoBom)
        $exactBytes = [System.IO.File]::ReadAllBytes($exactFile)
        if ($exactBytes.Length -ne $cap) { throw "Expected $cap bytes, got $($exactBytes.Length)" }
        $v = Read-VerifiedManifest -ManifestFile $exactFile -ManifestSha256 (Get-Sha256Hex $exactBytes)
        if ($v.Script.Length -ne $padLen) { throw 'Decoded script length mismatch' }

        $overFile = Join-Path $tempRoot 'over_10mb.json'
        [System.IO.File]::WriteAllText($overFile, ($prefix + ('a' * ($padLen + 1)) + $suffix), $Utf8NoBom)
        $overBytes = [System.IO.File]::ReadAllBytes($overFile)
        if ($overBytes.Length -ne ($cap + 1)) { throw "Expected $($cap + 1) bytes, got $($overBytes.Length)" }
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $overFile -ManifestSha256 (Get-Sha256Hex $overBytes) } -Pattern 'out of allowed bounds' -Because '10MB+1'
        'BVA passed: 10485760 bytes accepted, 10485761 bytes rejected'
    }

    Invoke-TestCase -Id 'A2-T2-03' -Name 'Real Read-VerifiedManifest rejects ReparsePoint junction on manifest path' -Body {
        $realDir = Join-Path $tempRoot 'real_staged'
        $juncDir = Join-Path $tempRoot 'junc_staged'
        $work = Join-Path $tempRoot 'work_junc'
        New-Item -ItemType Directory -Path $realDir, $work -Force | Out-Null
        $realFile = Join-Path $realDir 'm.json'
        [System.IO.File]::WriteAllText($realFile, ('{"script":"exit 0","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($realFile))

        New-TestJunction -LinkPath $juncDir -TargetPath $realDir
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile (Join-Path $juncDir 'm.json') -ManifestSha256 $sha } -Pattern 'ReparsePoint detected' -Because 'junction manifest'
        Remove-TestJunction -LinkPath $juncDir
        if (-not (Test-Path -LiteralPath $realFile -PathType Leaf)) { throw 'Unlinking junction deleted target file!' }
        'Junction ReparsePoint rejected by Read-VerifiedManifest and safely unlinked'
    }

    Invoke-TestCase -Id 'A2-T2-04' -Name 'Real Read-VerifiedManifest rejects missing/file workDir, bad encoding, and invalid UTF-8 bytes' -Body {
        $missingWork = Join-Path $tempRoot 'does_not_exist'
        $fileAsWork = Join-Path $tempRoot 'not_a_dir.txt'
        [System.IO.File]::WriteAllText($fileAsWork, 'hi', $Utf8NoBom)

        foreach ($badW in @($missingWork, $fileAsWork)) {
            $mf = Join-Path $tempRoot ('badwork_' + [Guid]::NewGuid().ToString('N') + '.json')
            [System.IO.File]::WriteAllText($mf, ('{"script":"exit 0","args":[],"workDir":' + ($badW | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
            $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($mf))
            $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $mf -ManifestSha256 $sha } -Pattern 'workDir' -Because $badW
        }

        $badEnc = Join-Path $tempRoot 'bad_enc.json'
        [System.IO.File]::WriteAllText($badEnc, ('{"script":"exit 0","args":[],"workDir":' + ($tempRoot | ConvertTo-Json) + ',"encoding":"cp1252"}'), $Utf8NoBom)
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $badEnc -ManifestSha256 (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($badEnc))) } -Pattern 'Unsupported manifest encoding' -Because 'bad encoding'

        $badUtf8 = Join-Path $tempRoot 'bad_utf8.json'
        $badBytes = [byte[]](0x7B, 0x22, 0xC3, 0x28, 0x22, 0x7D)
        [System.IO.File]::WriteAllBytes($badUtf8, $badBytes)
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $badUtf8 -ManifestSha256 (Get-Sha256Hex $badBytes) } -Because 'invalid UTF-8 manifest'
        'Rejected missing/file workDir, unsupported encoding, and invalid UTF-8 manifest'
    }

    Invoke-TestCase -Id 'A2-T2-05' -Name 'PS 5.1 ConvertTo-Json escapes &<>'' and reorders keys (proves raw-byte hash contract)' -Body {
        $ht = @{ script = "a & b < c > d 'e'"; args = @('1'); workDir = 'C:\Windows'; encoding = 'auto' }
        $psJson = $ht | ConvertTo-Json -Compress
        if ($psJson -notmatch '\\u0026' -or $psJson -notmatch '\\u0027') {
            throw "Expected PS 5.1 ConvertTo-Json to escape & and ', got: $psJson"
        }
        'Confirmed PS 5.1 ConvertTo-Json escapes HTML chars and requires raw-byte hashing'
    }

    Invoke-TestCase -Id 'A2-T2-06' -Name 'Real Remove-DirectoryTreeNoFollow unlinks junctions and deletes read-only files without touching target' -Body {
        $outside = Join-Path $tempRoot 'outside_keep'
        New-Item -ItemType Directory -Path $outside -Force | Out-Null
        $sentinel = Join-Path $outside 'keep.txt'
        [System.IO.File]::WriteAllText($sentinel, 'DO_NOT_DELETE', $Utf8NoBom)

        $runTree = Join-Path $tempRoot 'run_tree'
        $nested = Join-Path $runTree 'nested'
        New-Item -ItemType Directory -Path $nested -Force | Out-Null
        $roFile = Join-Path $nested 'readonly.txt'
        [System.IO.File]::WriteAllText($roFile, 'ro', $Utf8NoBom)
        [System.IO.File]::SetAttributes($roFile, [System.IO.FileAttributes]::ReadOnly)

        $nestedJunc = Join-Path $nested 'junc_to_outside'
        New-TestJunction -LinkPath $nestedJunc -TargetPath $outside

        Remove-DirectoryTreeNoFollow -Path $runTree
        if (Test-Path -LiteralPath $runTree) { throw "runTree was not deleted: $runTree" }
        if (-not (Test-Path -LiteralPath $sentinel -PathType Leaf) -or ([System.IO.File]::ReadAllText($sentinel, $Utf8Strict) -cne 'DO_NOT_DELETE')) {
            throw 'Remove-DirectoryTreeNoFollow followed nested junction and corrupted/deleted target!'
        }
        $null = $junctionsToCleanup.Remove($nestedJunc)

        # If root path itself is a junction, Remove-DirectoryTreeNoFollow must return without deleting target contents
        $topJunc = Join-Path $tempRoot 'top_junc'
        New-TestJunction -LinkPath $topJunc -TargetPath $outside
        Remove-DirectoryTreeNoFollow -Path $topJunc
        if (-not (Test-Path -LiteralPath $sentinel -PathType Leaf)) {
            throw 'Remove-DirectoryTreeNoFollow traversed root junction!'
        }
        Remove-TestJunction -LinkPath $topJunc
        'Remove-DirectoryTreeNoFollow deleted read-only tree and left junction targets intact'
    }

    Invoke-TestCase -Id 'A2-T1-06' -Name 'Installer payload deploy, runner precompiled DLL load, hash-mismatch fallback, idempotency, and Register-Plugin bundling' -Body {
        . $installerPath
        $srcDir = Join-Path $tempRoot 'inst_src'
        $destDir = Join-Path $tempRoot 'inst_dest'
        New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
        Copy-Item -LiteralPath $runnerPath -Destination (Join-Path $srcDir 'Invoke-ElevatedRunner.ps1') -Force
        Copy-Item -LiteralPath $runnerCsPath -Destination (Join-Path $srcDir 'RunnerNative.cs') -Force

        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Install-HardenedDirectory -Path $destDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $staleDll = Join-Path $destDir 'AgentElevation.Runner.0000000000000000.dll'
        [System.IO.File]::WriteAllBytes($staleDll, [byte[]](0x4D, 0x5A))

        $r1 = Install-RunnerPayload -SourceDir $srcDir -DestDir $destDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)
        if ($r1.Protocol -ne 2 -or -not (Test-Path -LiteralPath $r1.DllPath -PathType Leaf) -or -not (Test-Path -LiteralPath $r1.ManifestPath -PathType Leaf)) {
            throw 'Install-RunnerPayload missing DLL or runner.json'
        }
        if (Test-Path -LiteralPath $staleDll) { throw 'Install-RunnerPayload did not prune stale runner DLL' }
        if (Test-HasBom ([System.IO.File]::ReadAllBytes($r1.ManifestPath))) { throw 'runner.json must not have UTF-8 BOM' }
        $mfObj = ([System.IO.File]::ReadAllText($r1.ManifestPath, $Utf8Strict)) | ConvertFrom-Json
        if ([int]$mfObj.protocol -ne 2 -or $mfObj.runnerSha256 -cne $r1.RunnerSha256 -or $mfObj.nativeSha256 -cne $r1.NativeSha256) {
            throw "runner.json mismatch: $($mfObj | ConvertTo-Json -Compress)"
        }

        # Idempotent second install run
        $r2 = Install-RunnerPayload -SourceDir $srcDir -DestDir $destDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)
        if ($r2.DllPath -ne $r1.DllPath) { throw 'Idempotent rerun produced different DLL path' }

        # Run byte-load, tampered-CS Add-Type, and missing-DLL Add-Type fallback concurrently via isolated dir copies
        $destDirHm = Join-Path $tempRoot 'inst_dest_hm'
        $destDirFb = Join-Path $tempRoot 'inst_dest_fb'
        Copy-Item -LiteralPath $destDir -Destination $destDirHm -Recurse -Force
        Copy-Item -LiteralPath $destDir -Destination $destDirFb -Recurse -Force

        $destRunnerLoad = Join-Path $destDir 'Invoke-ElevatedRunner.ps1'
        $destRunnerHm = Join-Path $destDirHm 'Invoke-ElevatedRunner.ps1'
        $destCsHm = Join-Path $destDirHm 'RunnerNative.cs'
        $tamperedCsText = ([System.IO.File]::ReadAllText($destCsHm, $Utf8Strict)) + "`nnamespace AgentElevation { public static class RunnerProbeMarker { public const int Magic = 4242; } }`n"
        [System.IO.File]::WriteAllText($destCsHm, $tamperedCsText, $Utf8Bom)

        $destRunnerFb = Join-Path $destDirFb 'Invoke-ElevatedRunner.ps1'
        Remove-Item -LiteralPath (Join-Path $destDirFb (Split-Path -Leaf $r2.DllPath)) -Force
        [System.IO.File]::WriteAllBytes((Join-Path $destDirFb 'AgentElevation.Runner.deadbeefdeadbeef.dll'), [byte[]](0x00, 0x01, 0x02))

        $batchSpecs = @(
            @{ Label = 'load'; PsText = ". '$($destRunnerLoad -replace "'", "''")'; Initialize-RunnerNativeTypes; `$asm = [AgentElevation.RunnerNative].Assembly; Write-Output ('LOC=' + `$asm.Location + '|MOD=' + `$asm.ManifestModule.ScopeName + '|Q=' + [AgentElevation.RunnerNative]::QuoteCommandLineArg('a b'))"; TimeoutMs = 30000 },
            @{ Label = 'hm';   PsText = ". '$($destRunnerHm -replace "'", "''")'; Initialize-RunnerNativeTypes; `$mod = [AgentElevation.RunnerNative].Assembly.ManifestModule.ScopeName; `$t = 'AgentElevation.RunnerProbeMarker' -as [type]; `$mg = if (`$null -ne `$t) { `$t::Magic } else { -1 }; Write-Output ('MOD=' + `$mod + '|MAGIC=' + `$mg)"; TimeoutMs = 30000 },
            @{ Label = 'fb';   PsText = ". '$($destRunnerFb -replace "'", "''")'; Initialize-RunnerNativeTypes; Write-Output ('MOD=' + [AgentElevation.RunnerNative].Assembly.ManifestModule.ScopeName + '|Q=' + [AgentElevation.RunnerNative]::QuoteCommandLineArg('a b'))"; TimeoutMs = 30000 }
        )
        $batchByLabel = @{}
        foreach ($br in (Invoke-ChildBatch -Specs $batchSpecs -MaxConcurrency 3)) { $batchByLabel[$br.Label] = $br }

        $loadRes = $batchByLabel['load']
        if ($loadRes.ExitCode -ne 0 -or $loadRes.Stdout.Trim() -notmatch '^LOC=\|MOD=AgentElevation\.Runner\..+\|Q="a b"$') {
            throw "Expected byte-array DLL load (empty Location, Runner module), got exit=$($loadRes.ExitCode) out=$($loadRes.Stdout) err=$($loadRes.Stderr)"
        }
        $hmRes = $batchByLabel['hm']
        if ($hmRes.ExitCode -ne 0 -or $hmRes.Stdout.Trim() -match '^MOD=AgentElevation\.Runner\.' -or $hmRes.Stdout.Trim() -notmatch '\|MAGIC=4242$') {
            throw "Expected Add-Type compile from modified .cs bytes instead of old DLL, got exit=$($hmRes.ExitCode) out=$($hmRes.Stdout) err=$($hmRes.Stderr)"
        }
        $fbRes = $batchByLabel['fb']
        if ($fbRes.ExitCode -ne 0 -or $fbRes.Stdout.Trim() -match '^MOD=AgentElevation\.Runner\.' -or $fbRes.Stdout.Trim() -notmatch '\|Q="a b"$') {
            throw "Expected Add-Type fallback module, got exit=$($fbRes.ExitCode) out=$($fbRes.Stdout) err=$($fbRes.Stderr)"
        }

        # Register-Plugin.ps1 (in-process) must bundle sidecars\broker\helper\*.cs (and not legacy BrokerHelper.cs)
        $regDir = Join-Path $tempRoot 'reg_plugin'
        $regScript = Join-Path $RepoRoot 'Register-Plugin.ps1'
        $null = & $regScript -PluginRoot $regDir 6>$null
        if (-not (Test-Path -LiteralPath (Join-Path $regDir 'sidecars\broker\helper\Program.cs') -PathType Leaf)) {
            throw 'Register-Plugin.ps1 did not bundle sidecars\broker\helper\Program.cs'
        }
        $srcHelperCs = @(Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | ForEach-Object { $_.Name })
        foreach ($csName in $srcHelperCs) {
            if (-not (Test-Path -LiteralPath (Join-Path $regDir ("sidecars\broker\helper\$csName")) -PathType Leaf)) {
                throw "Register-Plugin.ps1 missing helper C# file: $csName"
            }
        }
        if (Test-Path -LiteralPath (Join-Path $regDir 'sidecars\broker\BrokerHelper.cs')) {
            throw 'Register-Plugin.ps1 bundled legacy BrokerHelper.cs'
        }
        'Verified non-elevated installer payload, byte-load DLL, hash-mismatch Add-Type fallback, idempotency, and Register-Plugin helper/*.cs bundle'
    }

    # Launch helper_cache build (bRes) + race_cache concurrent builds (r1, r2) after A2-T1-06 finishes
    Start-BgA6T207

    Invoke-TestCase -Id 'A2-T1-07' -Name 'Installer reuses the vetted runner helpers (dot-source), has no private copies, and path-chain AllowMissing/CheckChildren/junction semantics hold' -Body {
        . $installerPath
        foreach ($fn in @('Test-PathSegmentChainNoReparsePoint', 'Test-RunnerTmpDirectory')) {
            $cmd = Get-Command $fn -CommandType Function
            if ($cmd.ScriptBlock.File -ne $runnerPath) { throw "$fn must come from the dot-sourced runner, got: $($cmd.ScriptBlock.File)" }
        }
        foreach ($gone in @('Assert-AncestryNoReparsePoint', 'Test-PathNoReparsePoint')) {
            if (Get-Command $gone -ErrorAction SilentlyContinue) { throw "Installer must not keep a private copy: $gone" }
        }
        $modeValid = @((Get-Command Test-ObjectSecurityCompliance).Parameters['Mode'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
            ForEach-Object { $_.ValidValues })
        if ($modeValid -contains 'ProgramDataAdminOnly') {
            throw 'ProgramDataAdminOnly mode must be gone (ProgramData dirs use Test-RunnerTmpDirectory)'
        }

        $base = Join-Path $tempRoot 'chain_reuse'
        $realDir = Join-Path $base 'real'
        New-Item -ItemType Directory -Path $realDir -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $realDir 'f.txt'), 'x', $Utf8NoBom)

        # AllowMissing: missing leaf and missing intermediate segments are tolerated, an existing file leaf is not a directory.
        Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'not_yet\deeper') -RequireLeafDirectory -AllowMissing
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'not_yet') -RequireLeafDirectory } -Pattern 'does not exist' -Because 'missing without -AllowMissing'
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'f.txt') -RequireLeafDirectory -AllowMissing } -Pattern 'Expected directory' -Because 'file where directory required'

        # CheckChildren: a junction among the direct children is rejected; without the switch the directory itself is fine.
        $outside = Join-Path $base 'outside'
        New-Item -ItemType Directory -Path $outside -Force | Out-Null
        $childJunc = Join-Path $realDir 'child_junc'
        New-TestJunction -LinkPath $childJunc -TargetPath $outside
        Test-PathSegmentChainNoReparsePoint -Path $realDir -RequireLeafDirectory
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path $realDir -RequireLeafDirectory -CheckChildren } -Pattern 'ReparsePoint detected on child' -Because 'junction child'
        $null = Assert-Throws { Install-HardenedDirectory -Path $realDir } -Pattern 'ReparsePoint detected on child' -Because 'Install-HardenedDirectory child sweep'
        Remove-TestJunction -LinkPath $childJunc
        if (-not (Test-Path -LiteralPath (Join-Path $realDir 'f.txt'))) { throw 'junction cleanup damaged real dir' }

        # Parent junction on the way to a not-yet-created target is rejected even with -AllowMissing.
        $parentJunc = Join-Path $base 'parent_junc'
        New-TestJunction -LinkPath $parentJunc -TargetPath $outside
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $parentJunc 'new_leaf') -RequireLeafDirectory -AllowMissing } -Pattern 'ReparsePoint detected' -Because 'junction ancestor'
        Remove-TestJunction -LinkPath $parentJunc
        'Installer dot-sources the vetted runner helpers; chain AllowMissing/CheckChildren/junction checks verified'
    }

    Invoke-TestCase -Id 'A2-T1-08' -Name 'Register-Plugin bundles via one list + broker mjs glob, drops stale files, merges sidecar.json (unknown keys kept), and -LinkSource clears broker copies' -Body {
        $fakeSrc = Join-Path $tempRoot 'reg_src'
        $files = [ordered]@{
            'plugin.json' = '{"name":"x"}'; 'README.md' = 'r'; 'LICENSE' = 'l'; 'assets\logo.svg' = '<svg/>'; 'assets\shot.png' = 'png'
            'docs\ARCHITECTURE.md' = '# arch'; 'docs\SECURITY.md' = '# sec'
            'tools\Invoke-Elevated.ps1' = '#cli'; 'skills\elevated-execution\SKILL.md' = 's'
            'sidecars\broker\package.json' = '{}'; 'sidecars\broker\main.mjs' = 'm'; 'sidecars\broker\extra_module.mjs' = 'e'
            'sidecars\broker\broker_helper.ps1' = 'h'; 'sidecars\broker\helper\Program.cs' = 'c'; 'sidecars\broker\helper\BrokerEngine.cs' = 'e'; 'sidecars\broker\index.html' = 'i'
            'sidecars\broker\styles.css' = 'c'; 'sidecars\broker\app.js' = 'a'
            'sidecars\broker\sidecar.json' = '{"command":"node","args":["main.mjs"],"env":{"FOO":"bar"},"x_custom":{"keep":[1,2]},"ui_config":{"views":[{"path":"/"},{"path":"/second"}]}}'
        }
        foreach ($rel in $files.Keys) {
            $p = Join-Path $fakeSrc $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, $files[$rel], $Utf8NoBom)
        }
        $fakeReg = Join-Path $fakeSrc 'Register-Plugin.ps1'
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'Register-Plugin.ps1') -Destination $fakeReg -Force

        $dest = Join-Path $tempRoot 'reg_dest'
        foreach ($stale in @('sidecars\broker\old_module.mjs', 'assets\old-screenshot.png', 'docs\old_doc.md', 'tools\gone.ps1')) {
            $p = Join-Path $dest $stale
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, 'stale', $Utf8NoBom)
        }

        $null = & $fakeReg -PluginRoot $dest 6>$null
        foreach ($rel in @('plugin.json', 'README.md', 'LICENSE', 'assets\logo.svg', 'docs\ARCHITECTURE.md', 'docs\SECURITY.md', 'tools\Invoke-Elevated.ps1', 'skills\elevated-execution\SKILL.md', 'sidecars\broker\main.mjs', 'sidecars\broker\extra_module.mjs', 'sidecars\broker\helper\Program.cs', 'sidecars\broker\helper\BrokerEngine.cs', 'sidecars\broker\app.js')) {
            if (-not (Test-Path -LiteralPath (Join-Path $dest $rel) -PathType Leaf)) { throw "Bundle missing $rel" }
        }
        foreach ($rel in @('assets\shot.png', 'assets\old-screenshot.png', 'docs\old_doc.md', 'sidecars\broker\old_module.mjs', 'tools\gone.ps1')) {
            if (Test-Path -LiteralPath (Join-Path $dest $rel)) { throw "Bundle must not contain $rel" }
        }
        $sc = [System.IO.File]::ReadAllText((Join-Path $dest 'sidecars\broker\sidecar.json'), $Utf8Strict) | ConvertFrom-Json
        if (@($sc.args).Count -ne 1 -or $sc.args[0] -ne 'main.mjs') { throw "args mismatch: $($sc.args -join ',')" }
        if ($sc.env.FOO -ne 'bar' -or -not $sc.env.ELEVATED_EXEC_SYNCED_AT) { throw "env merge failed: $($sc.env | ConvertTo-Json -Compress)" }
        if (@($sc.x_custom.keep).Count -ne 2 -or @($sc.ui_config.views).Count -ne 2) { throw "unknown keys/extra views dropped: $($sc | ConvertTo-Json -Depth 8 -Compress)" }
        if (Test-HasBom ([System.IO.File]::ReadAllBytes((Join-Path $dest 'sidecars\broker\sidecar.json')))) { throw 'sidecar.json must not have a BOM' }
        if (Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Filter '*.tmp') { throw 'temp sidecar left behind' }

        # -LinkSource (in-process): broker copies removed, args point at the checkout, source files untouched.
        $null = & $fakeReg -PluginRoot $dest -LinkSource 6>$null
        $left = @(Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Recurse -File | ForEach-Object { $_.Name })
        if ($left.Count -ne 1 -or $left[0] -ne 'sidecar.json') { throw "Link mode must leave only sidecar.json in broker dir, got: $($left -join ',')" }
        $leftDirs = @(Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Recurse -Directory)
        if ($leftDirs.Count -ne 0) { throw "Link mode left empty subdirectories behind: $(($leftDirs | ForEach-Object { $_.FullName }) -join ',')" }
        $sc2 = [System.IO.File]::ReadAllText((Join-Path $dest 'sidecars\broker\sidecar.json'), $Utf8Strict) | ConvertFrom-Json
        if ($sc2.args[0] -ne (($fakeSrc -replace '\\', '/') + '/sidecars/broker/main.mjs')) { throw "link args mismatch: $($sc2.args -join ',')" }
        if (-not (Test-Path -LiteralPath (Join-Path $fakeSrc 'sidecars\broker\extra_module.mjs'))) { throw 'source was modified' }
        'Verified bundle list + mjs glob, logo-only assets, stale removal, sidecar.json merge, and -LinkSource cleanup'
    }

    # ==================== AREA 6: PRE-FLIGHT, ACL, PIPE SDDL, WINFORMS ====================

    Invoke-TestCase -Id 'A6-T1-01' -Name 'Real PreflightNative.ProbeSessionState (Session, WinSta0, WTS, OpenInputDesktop)' -Body {
        $st = [AgentElevation.PreflightNative]::ProbeSessionState()
        if ($st.SessionId -eq 0) { throw 'Unexpected SessionId=0' }
        if ($st.WinSta -cne 'WinSta0') { throw "Expected WinSta0, got $($st.WinSta)" }
        if (-not $st.ConnectOk -or $st.ConnectState -ne 0) { throw "Expected WTSActive(0), got ok=$($st.ConnectOk) state=$($st.ConnectState)" }
        if (-not $st.InfoExOk -or $st.InfoExBytes -lt 20 -or $st.Level -ne 1 -or $st.SessionFlags -ne 1) {
            throw "Expected WTSSessionInfoEx unlocked, got ok=$($st.InfoExOk) bytes=$($st.InfoExBytes) lvl=$($st.Level) flags=$($st.SessionFlags)"
        }
        if (-not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default') {
            throw "Expected InputDesktop=Default, got ok=$($st.InputDesktopOk) name=$($st.InputDesktopName) err=$($st.InputDesktopError)"
        }
        if ($st.ThreadDesktop -ne 'Default' -and $st.ThreadDesktop -notlike 'exebox-*') {
            throw "Unexpected ThreadDesktop: $($st.ThreadDesktop)"
        }
        "Session=$($st.SessionId) WinSta=$($st.WinSta) ThreadDesk=$($st.ThreadDesktop) InputDesk=$($st.InputDesktopName) WTSFlags=$($st.SessionFlags)"
    }

    Invoke-TestCase -Id 'A6-T1-02' -Name 'Real Evaluate-PreflightState accepts valid WinSta0\Default unlocked state' -Body {
        $res = Evaluate-PreflightState -SessionId 1 -WinSta 'WinSta0' -ThreadDesktop 'Default' `
            -ConnectOk $true -ConnectState 0 -InfoExOk $true -InfoExBytes 232 -Level 1 -SessionFlags 1 `
            -InputDesktopOk $true -InputDesktopName 'Default' -InputDesktopError 0
        if (-not $res.ok -or $res.exitCode -ne 0 -or $res.code -ne 'OK') {
            throw "Expected OK/0, got $($res | ConvertTo-Json -Compress)"
        }
        'Real Evaluate-PreflightState accepted valid WinSta0\Default unlocked state'
    }

    Invoke-TestCase -Id 'A6-T1-03' -Name 'Real Test-RunnerPathSecurity & Test-RunnerTmpDirectory on raw-SID hardened dirs (S-1-3-0 InheritOnly & S-1-15-2-2)' -Body {
        $simPf = Join-Path $tempRoot 'SimProgramFiles'
        $appDir = Join-Path $simPf 'AgentElevation'
        $runnerLeaf = Join-Path $appDir 'Invoke-ElevatedRunner.ps1'
        $csLeaf = Join-Path $appDir 'RunnerNative.cs'
        $mfLeaf = Join-Path $appDir 'runner.json'
        New-Item -ItemType Directory -Path $appDir -Force | Out-Null
        [System.IO.File]::WriteAllText($runnerLeaf, "# dummy`r`n", $Utf8Bom)
        [System.IO.File]::WriteAllText($csLeaf, "namespace AgentElevation {}`r`n", $Utf8Bom)
        $rSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerLeaf))
        $cSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($csLeaf))
        [System.IO.File]::WriteAllText($mfLeaf, (@{ protocol = 2; runnerSha256 = $rSha; nativeSha256 = $cSha } | ConvertTo-Json -Compress), $Utf8NoBom)

        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        $sidSys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
        $sidAdm = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $sidCreator = New-Object System.Security.Principal.SecurityIdentifier('S-1-3-0')
        $sidUnmapped = New-Object System.Security.Principal.SecurityIdentifier('S-1-15-2-2')

        # Intermediate ProgramFiles-like dir with S-1-3-0 InheritOnly
        Set-ProtectedAcl -Path $simPf -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidCreator, 'FullControl', 'ContainerInherit,ObjectInherit', 'InheritOnly', 'Allow'))
        )
        # Immediate parent & leaves with Users RX + unmapped S-1-15-2-2 RX
        $hardRules = @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUnmapped, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        Set-ProtectedAcl -Path $appDir -Rules $hardRules
        $leafRules = @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'None', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'None', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'None', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'None', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUnmapped, 'ReadAndExecute', 'None', 'None', 'Allow'))
        )
        foreach ($lf in @($runnerLeaf, $csLeaf, $mfLeaf)) { Set-ProtectedAcl -Path $lf -IsFile $true -Rules $leafRules }

        $secRes = Test-RunnerPathSecurity -RunnerPath $runnerLeaf -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids -ProgramFilesDirs @($simPf)
        if (-not $secRes.ok) { throw "Test-RunnerPathSecurity rejected valid hardened tree: $($secRes | ConvertTo-Json -Compress)" }

        # Also exercise real Test-RunnerTmpDirectory on hardened tmp dir pair
        $aeDir = Join-Path $tempRoot 'tmp_ae_dir'
        $aeTmp = Join-Path $aeDir 'tmp'
        New-Item -ItemType Directory -Path $aeTmp -Force | Out-Null
        $tmpRules = @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        Set-ProtectedAcl -Path $aeDir -Rules $tmpRules
        Set-ProtectedAcl -Path $aeTmp -Rules $tmpRules
        if (-not (Test-RunnerTmpDirectory -TmpRoot $aeTmp -AgentElevationDir $aeDir -ExpectedOwnerSids @($currentUserSid, 'S-1-5-18', 'S-1-5-32-544') -ExpectedAccessSids @($currentUserSid, 'S-1-5-18', 'S-1-5-32-544'))) {
            throw 'Test-RunnerTmpDirectory returned false'
        }
        'Verified real Test-RunnerPathSecurity (S-1-3-0 InheritOnly + S-1-15-2-2) and Test-RunnerTmpDirectory'
    }

    Invoke-TestCase -Id 'A6-T1-04' -Name 'Real PipeSecurityFactory.CreateHardenedPipeSecurity SDDL exactness and NamedPipeServerStream (inBuffer=65536)' -Body {
        $ps = [AgentElevation.PipeSecurityFactory]::CreateHardenedPipeSecurity()
        $sddl = $ps.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
        if ($sddl -cne $expectedPipeSddl) { throw "SDDL mismatch: expected=$expectedPipeSddl actual=$sddl" }

        $pipeName = 'ag-elev-' + ([Guid]::NewGuid().ToString('N'))
        $server = New-Object System.IO.Pipes.NamedPipeServerStream(
            $pipeName, [System.IO.Pipes.PipeDirection]::In, 1,
            [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous,
            65536, 0, $ps
        )
        try { if (-not $server) { throw 'Failed to create NamedPipeServerStream' } }
        finally { $server.Dispose() }
        "Exact SDDL verified and NamedPipeServerStream($pipeName) created via PipeSecurityFactory.CreateHardenedPipeSecurity"
    }

    Invoke-TestCase -Id 'A6-T2-01' -Name 'Real Evaluate-PreflightState negative BVA (Session 0, exebox-*, Disconnected, Locked, UNKNOWN, AccessDenied)' -Body {
        $negatives = @(
            @{ Label = 'Session0'; Args = @{ SessionId = 0; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'ServiceWinSta'; Args = @{ SessionId = 1; WinSta = 'Service-0x0-3e7$'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'ExeboxDesktop'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'exebox-6ZXR4U'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'WTSDisconnected'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 4; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'SessionLocked'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 0; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'SessionFlagsUnknown'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = -1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'ShortInfoExBytes'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 16; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
            @{ Label = 'WinlogonAccessDenied'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $false; InputDesktopName = $null; InputDesktopError = 5 } }
        )
        foreach ($n in $negatives) {
            $p = $n.Args
            $r = Evaluate-PreflightState @p
            if ($r.ok -or $r.exitCode -ne 1202 -or $r.code -ne 'E_SESSION_NOT_INTERACTIVE') {
                throw "Negative case $($n.Label) not rejected as 1202: $($r | ConvertTo-Json -Compress)"
            }
        }
        "All $($negatives.Count) negative pre-flight states failed closed with 1202"
    }

    Invoke-TestCase -Id 'A6-T2-02' -Name 'Real Test-RunnerPathSecurity rejects inherited ACLs on immediate parent directory' -Body {
        $inhDir = Join-Path $tempRoot 'inherited_dir'
        New-Item -ItemType Directory -Path $inhDir -Force | Out-Null
        $leaf = Join-Path $inhDir 'runner.ps1'
        [System.IO.File]::WriteAllText($leaf, "# 1`r`n", $Utf8Bom)
        $acl = [System.IO.Directory]::GetAccessControl($inhDir, [System.Security.AccessControl.AccessControlSections]::Access)
        $acl.SetAccessRuleProtection($false, $true)
        [System.IO.Directory]::SetAccessControl($inhDir, $acl)

        $res = Test-RunnerPathSecurity -RunnerPath $leaf -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($res.ok -or $res.exitCode -ne 1204 -or $res.detail -notmatch 'ACL inheritance must be disabled') {
            throw "Expected inheritance rejection, got: $($res | ConvertTo-Json -Compress)"
        }
        'Real Test-RunnerPathSecurity rejected inherited parent ACL'
    }

    Invoke-TestCase -Id 'A6-T2-03' -Name 'Real Test-RunnerPathSecurity rejects non-admin write ACE, non-InheritOnly S-1-3-0, Deny ACE, and :Zone.Identifier' -Body {
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        $sidSys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
        $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $sidCreator = New-Object System.Security.Principal.SecurityIdentifier('S-1-3-0')

        # 1. Users Modify
        $d1 = Join-Path $tempRoot 'bad_write_ace'
        New-Item -ItemType Directory -Path $d1 -Force | Out-Null
        $f1 = Join-Path $d1 'r.ps1'
        [System.IO.File]::WriteAllText($f1, "# 1`r`n", $Utf8Bom)
        Set-ProtectedAcl -Path $d1 -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $r1 = Test-RunnerPathSecurity -RunnerPath $f1 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($r1.ok -or $r1.detail -notmatch 'Non-admin write/ACL ACE') { throw "Failed to reject Users Modify ACE: $($r1 | ConvertTo-Json -Compress)" }

        # 2. Non-InheritOnly S-1-3-0
        $d2 = Join-Path $tempRoot 'bad_creator_owner'
        New-Item -ItemType Directory -Path $d2 -Force | Out-Null
        $f2 = Join-Path $d2 'r.ps1'
        [System.IO.File]::WriteAllText($f2, "# 1`r`n", $Utf8Bom)
        Set-ProtectedAcl -Path $d2 -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidCreator, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $r2 = Test-RunnerPathSecurity -RunnerPath $f2 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($r2.ok -or $r2.detail -notmatch 'Non-admin write/ACL ACE') { throw "Failed to reject non-InheritOnly S-1-3-0 ACE: $($r2 | ConvertTo-Json -Compress)" }

        # 3. Deny ACE
        $d3 = Join-Path $tempRoot 'bad_deny_ace'
        New-Item -ItemType Directory -Path $d3 -Force | Out-Null
        $f3 = Join-Path $d3 'r.ps1'
        [System.IO.File]::WriteAllText($f3, "# 1`r`n", $Utf8Bom)
        Set-ProtectedAcl -Path $d3 -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'WriteData', 'ContainerInherit,ObjectInherit', 'None', 'Deny'))
        )
        $r3 = Test-RunnerPathSecurity -RunnerPath $f3 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($r3.ok -or $r3.detail -notmatch 'Disallowed Deny ACE') { throw "Failed to reject Deny ACE: $($r3 | ConvertTo-Json -Compress)" }

        # 4. :Zone.Identifier ADS on leaf runner
        $d4 = Join-Path $tempRoot 'bad_zone_ads'
        New-Item -ItemType Directory -Path $d4 -Force | Out-Null
        $f4 = Join-Path $d4 'r.ps1'
        [System.IO.File]::WriteAllText($f4, "# 1`r`n", $Utf8Bom)
        Set-ProtectedAcl -Path $d4 -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        Set-Content -LiteralPath $f4 -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
        $r4 = Test-RunnerPathSecurity -RunnerPath $f4 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($r4.ok -or $r4.detail -notmatch 'Zone\.Identifier') { throw "Failed to reject Zone.Identifier ADS: $($r4 | ConvertTo-Json -Compress)" }

        'Rejected Users Modify, non-InheritOnly S-1-3-0, Deny ACE, and :Zone.Identifier ADS'
    }

    Invoke-TestCase -Id 'A6-T2-04' -Name 'Real Test-RunnerPathSecurity rejects untrusted owner SID (non-admin vs SYSTEM/Admins/TrustedInstaller)' -Body {
        if ($adminSids -contains $currentUserSid) { Skip-TestCase 'Running as SYSTEM/Admin' }
        $dir = Join-Path $tempRoot 'untrusted_owner'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $leaf = Join-Path $dir 'r.ps1'
        [System.IO.File]::WriteAllText($leaf, "# 1`r`n", $Utf8Bom)
        $res = Test-RunnerPathSecurity -RunnerPath $leaf -TrustedWriteSids $tempTrustedSids
        if ($res.ok -or $res.exitCode -ne 1204 -or $res.detail -notmatch 'Untrusted owner SID') {
            throw "Expected untrusted owner rejection, got: $($res | ConvertTo-Json -Compress)"
        }
        "Rejected untrusted owner SID ($($res.detail))"
    }

    Invoke-TestCase -Id 'A6-T2-05' -Name 'Real Test-RunnerPathSecurity & Test-PathSegmentChainNoReparsePoint reject intermediate parent junction' -Body {
        $targetParent = Join-Path $tempRoot 'target_parent'
        $subInTarget = Join-Path $targetParent 'sub'
        New-Item -ItemType Directory -Path $subInTarget -Force | Out-Null
        $leafTarget = Join-Path $subInTarget 'Invoke-ElevatedRunner.ps1'
        [System.IO.File]::WriteAllText($leafTarget, "# 1`r`n", $Utf8Bom)

        $juncParent = Join-Path $tempRoot 'junc_parent'
        New-TestJunction -LinkPath $juncParent -TargetPath $targetParent
        $nestedPath = Join-Path $juncParent 'sub\Invoke-ElevatedRunner.ps1'

        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path $nestedPath } -Pattern 'ReparsePoint detected' -Because 'Test-PathSegmentChainNoReparsePoint'
        $secRes = Test-RunnerPathSecurity -RunnerPath $nestedPath -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($secRes.ok -or $secRes.detail -notmatch 'ReparsePoint detected') {
            throw "Test-RunnerPathSecurity failed to reject intermediate junction: $($secRes | ConvertTo-Json -Compress)"
        }

        Remove-TestJunction -LinkPath $juncParent
        if (-not (Test-Path -LiteralPath $subInTarget -PathType Container)) { throw 'Junction cleanup removed target sub directory!' }
        'Both runner and helper rejected intermediate junction segment cleanly'
    }

    Invoke-TestCase -Id 'A6-T2-06' -Name 'PipeSecurity negative check and FILE_FLAG_FIRST_PIPE_INSTANCE (maxInstances=1) via PipeSecurityFactory.CreateHardenedPipeSecurity' -Body {
        $weakPs = New-Object System.IO.Pipes.PipeSecurity
        $weakPs.SetAccessRuleProtection($true, $false)
        $weakPs.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-3-4')), [System.IO.Pipes.PipeAccessRights]::ReadWrite, [System.Security.AccessControl.AccessControlType]::Allow)))
        if ($weakPs.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -ceq $expectedPipeSddl) {
            throw 'Weak PipeSecurity matched expected hardened SDDL'
        }

        $hardPs = [AgentElevation.PipeSecurityFactory]::CreateHardenedPipeSecurity()
        $pipeName = 'ag-elev-' + ([Guid]::NewGuid().ToString('N'))
        $s1 = New-Object System.IO.Pipes.NamedPipeServerStream($pipeName, [System.IO.Pipes.PipeDirection]::In, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous, 65536, 0, $hardPs)
        try {
            $null = Assert-Throws {
                $s2 = New-Object System.IO.Pipes.NamedPipeServerStream($pipeName, [System.IO.Pipes.PipeDirection]::In, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous, 65536, 0, $hardPs)
                $s2.Dispose()
            } -Because 'duplicate pipe server instance'
        }
        finally { $s1.Dispose() }
        'Weak SDDL distinguished and duplicate pipe instance blocked'
    }

    Invoke-TestCase -Id 'A6-T2-07' -Name 'Helper DLL cache (-BuildCache, byte load, hash-mismatch fallback, concurrent race) & protocol/runner.json mismatch => 1204' -Body {
        # 1. Helper DLL cache build, stale pruning, warm load, hash mismatch fallback, and concurrent race
        Start-BgA6T207
        $cacheDir = $script:BgA6T207.CacheDir
        $staleHelperDll = $script:BgA6T207.StaleHelperDll
        $raceDir = $script:BgA6T207.RaceDir

        $bRes = Wait-BgChild $script:BgA6T207.BuildHandle
        if ($bRes.ExitCode -ne 0) { throw "broker_helper.ps1 -BuildCache failed: $($bRes.Stderr)" }
        $bObj = ($bRes.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json
        if (-not $bObj.ok -or -not (Test-Path -LiteralPath $bObj.dllPath -PathType Leaf)) { throw "Invalid -BuildCache output: $($bRes.Stdout)" }
        if (Test-Path -LiteralPath $staleHelperDll) { throw 'Stale helper DLL was not pruned' }

        # Prepare hash-mismatch fallback helper dir
        $modHelperDir = Join-Path $tempRoot 'mod_helper'
        $modCsDir = Join-Path $modHelperDir 'helper'
        New-Item -ItemType Directory -Path $modCsDir -Force | Out-Null
        Copy-Item -LiteralPath $helperPath -Destination (Join-Path $modHelperDir 'broker_helper.ps1') -Force
        Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $modCsDir -Force }
        $modProgramCs = Join-Path $modCsDir 'Program.cs'
        $modCs = ([System.IO.File]::ReadAllText($modProgramCs, $Utf8Strict)) + "`nnamespace AgentElevation { public static class HelperProbeMarker { public const int Magic = 7373; } }`n"
        [System.IO.File]::WriteAllText($modProgramCs, $modCs, $Utf8Bom)
        $modHelperPs = Join-Path $modHelperDir 'broker_helper.ps1'

        # Run warm load and hash-mismatch fallback concurrently (r1 + r2 race already running since post-A2-T1-06)
        $helperBatchSpecs = @(
            @{ Label = 'warm'; PsText = ". '$($helperPath -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$a1 = [AgentElevation.PreflightNative].Assembly; `$a2 = [AgentElevation.BrokerEngine].Assembly; Write-Output ('SAME=' + (`$a1 -eq `$a2) + '|LOC=' + `$a1.Location + '|MOD=' + `$a1.ManifestModule.ScopeName)"; TimeoutMs = 20000 },
            @{ Label = 'fb';   PsText = ". '$($modHelperPs -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$mod = [AgentElevation.PreflightNative].Assembly.ManifestModule.ScopeName; `$t = 'AgentElevation.HelperProbeMarker' -as [type]; `$mg = if (`$null -ne `$t) { `$t::Magic } else { -1 }; Write-Output ('MOD=' + `$mod + '|MAGIC=' + `$mg)"; TimeoutMs = 25000 }
        )
        $helperBatchByLabel = @{}
        foreach ($hr in (Invoke-ChildBatch -Specs $helperBatchSpecs -MaxConcurrency 2)) {
            $helperBatchByLabel[$hr.Label] = $hr
        }

        $warmRes = $helperBatchByLabel['warm']
        if ($warmRes.ExitCode -ne 0 -or $warmRes.Stdout.Trim() -notmatch '^SAME=True\|LOC=\|MOD=AgentElevation\.Helper\.') {
            throw "Expected single precompiled byte-loaded assembly, got exit=$($warmRes.ExitCode) out=$($warmRes.Stdout) err=$($warmRes.Stderr)"
        }
        $fbRes = $helperBatchByLabel['fb']
        if ($fbRes.ExitCode -ne 0 -or $fbRes.Stdout.Trim() -match '^MOD=AgentElevation\.Helper\.' -or $fbRes.Stdout.Trim() -notmatch '\|MAGIC=7373$') {
            throw "Expected in-memory compile fallback on hash mismatch, got exit=$($fbRes.ExitCode) out=$($fbRes.Stdout) err=$($fbRes.Stderr)"
        }
        foreach ($rh in $script:BgA6T207.RaceHandles) {
            $rr = Wait-BgChild $rh.Handle
            if ($rr.ExitCode -ne 0) { throw "Concurrent -BuildCache ($($rh.Label)) failed: $($rr.Stderr) $($rr.Stdout)" }
        }
        $dlls = @(Get-ChildItem -LiteralPath $raceDir -Filter 'AgentElevation.Helper.*.dll')
        if ($dlls.Count -ne 1) { throw "Expected exactly 1 cached helper DLL after concurrent build, got $($dlls.Count): $($dlls.Name -join ', ')" }

        # Negative cache-poisoning test (in-process): overwrite AgentElevation.Helper.<sha16>.dll with garbage bytes -> Build-BrokerHelperCache must replace it
        [System.IO.File]::WriteAllBytes($bObj.dllPath, [byte[]](0x4E, 0x4F, 0x54, 0x41, 0x44, 0x4C, 0x4C, 0x00))
        $repairObj = Build-BrokerHelperCache -CacheDir $cacheDir
        if (-not $repairObj.ok -or $repairObj.cached -or $repairObj.dllPath -ne $bObj.dllPath) {
            throw "Expected corrupt DLL rebuild (cached=false), got: $($repairObj | ConvertTo-Json -Compress)"
        }
        $repairedAsm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($bObj.dllPath))
        if ($null -eq $repairedAsm.GetType('AgentElevation.PreflightNative', $false) -or $null -eq $repairedAsm.GetType('AgentElevation.BrokerEngine', $false)) {
            throw 'Repaired helper DLL missing AgentElevation.PreflightNative or AgentElevation.BrokerEngine'
        }

        # 2. Protocol / runner.json / RunnerNative.cs mismatch -> 1204
        $pDir = Join-Path $tempRoot 'proto_chk'
        New-Item -ItemType Directory -Path $pDir -Force | Out-Null
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Set-ProtectedAcl -Path $pDir -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $pRun = Join-Path $pDir 'Invoke-ElevatedRunner.ps1'
        $pCs = Join-Path $pDir 'RunnerNative.cs'
        $pMf = Join-Path $pDir 'runner.json'
        $resetFiles = {
            [System.IO.File]::WriteAllText($pRun, "# runner v2`r`n", $Utf8Bom)
            [System.IO.File]::WriteAllText($pCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
            $rs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun))
            $cs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
            [System.IO.File]::WriteAllText($pMf, (@{ protocol = 2; runnerSha256 = $rs; nativeSha256 = $cs } | ConvertTo-Json -Compress), $Utf8NoBom)
        }

        & $resetFiles
        if (-not (Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids).ok) {
            throw 'Baseline proto_chk dir failed unexpectedly'
        }

        $expectedMsg = 'Runner outdated or incomplete: re-run Install-ElevationRunner.ps1'
        # Missing runner.json
        Remove-Item -LiteralPath $pMf -Force
        $m1 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m1.ok -or $m1.exitCode -ne 1204 -or $m1.detail -ne $expectedMsg) { throw "Missing runner.json mismatch: $($m1 | ConvertTo-Json -Compress)" }

        # Missing RunnerNative.cs
        & $resetFiles; Remove-Item -LiteralPath $pCs -Force
        $m2 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m2.ok -or $m2.exitCode -ne 1204 -or $m2.detail -ne $expectedMsg) { throw "Missing RunnerNative.cs mismatch: $($m2 | ConvertTo-Json -Compress)" }

        # Wrong protocol version
        & $resetFiles
        $rs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun)); $cs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
        [System.IO.File]::WriteAllText($pMf, (@{ protocol = 1; runnerSha256 = $rs0; nativeSha256 = $cs0 } | ConvertTo-Json -Compress), $Utf8NoBom)
        $m3 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m3.ok -or $m3.exitCode -ne 1204 -or $m3.detail -ne $expectedMsg) { throw "Wrong protocol mismatch: $($m3 | ConvertTo-Json -Compress)" }

        # Tampered runner / native SHA-256
        & $resetFiles; [System.IO.File]::WriteAllText($pRun, "# tampered`r`n", $Utf8Bom)
        $m4 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m4.ok -or $m4.exitCode -ne 1204 -or $m4.detail -ne $expectedMsg) { throw "runnerSha256 mismatch: $($m4 | ConvertTo-Json -Compress)" }

        & $resetFiles; [System.IO.File]::WriteAllText($pCs, "namespace Tampered {}`r`n", $Utf8Bom)
        $m5 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m5.ok -or $m5.exitCode -ne 1204 -or $m5.detail -ne $expectedMsg) { throw "nativeSha256 mismatch: $($m5 | ConvertTo-Json -Compress)" }

        # Zone.Identifier ADS on RunnerNative.cs -> 1204
        & $resetFiles; Set-Content -LiteralPath $pCs -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
        $m6 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m6.ok -or $m6.exitCode -ne 1204 -or $m6.detail -notmatch 'Zone\.Identifier') { throw "Zone.Identifier on RunnerNative.cs not rejected: $($m6 | ConvertTo-Json -Compress)" }

        'Verified helper DLL cache (build/warm/corrupt-repair/fallback/concurrent race) and all 6 runner protocol/completeness checks'
    }

    # Wave 2 background launch: visibility probes + A6-T2-09 AppDomain child overlapped with A6-T2-08, A2-T1-09, A2-T1-10, A6-T2-09
    Start-BgA6Repo02
    Start-BgA6Repo08
    Start-BgA6T209AppDom

    Invoke-TestCase -Id 'A2-T1-05' -Name 'Real RunnerNative.BuildCommandLineArgs preserves spaces, quotes, empty args, trailing backslashes in PS 5.1' -Body {
        Start-BgA2T105
        $testArgs = $script:BgA2T105.TestArgs
        $res = Wait-BgChild $script:BgA2T105.Handle
        if ($res.ExitCode -ne 0) { throw "Child exited $($res.ExitCode): $($res.Stderr)" }

        $lines = @($res.Stdout -split "`r?`n" | Where-Object { $_ -like 'ARG=*' })
        if ($lines.Count -ne $testArgs.Count) { throw "Expected $($testArgs.Count) args, got $($lines.Count): $($res.Stdout)" }
        for ($i = 0; $i -lt $testArgs.Count; $i++) {
            $got = $lines[$i].Substring(4)
            if ($got -cne $testArgs[$i]) { throw "Arg $i mismatch: expected [$($testArgs[$i])] got [$got]" }
        }
        "All $($testArgs.Count) complex Win32 args round-tripped via RunnerNative.BuildCommandLineArgs"
    }

    Invoke-TestCase -Id 'A2-REPO-01' -Name 'Repo RunnerNative.cs & Invoke-ElevatedRunner.ps1 no KILL_ON_JOB_CLOSE (comment-stripped pin) & non-elevated fail-closed' -Body {
        Start-BgA2Repo01
        $strippedPs = Get-CommentStrippedText -Path $runnerPath -StripCComments
        $strippedCs = Get-CommentStrippedText -Path $runnerCsPath -StripCComments
        $combined = $strippedPs + "`n" + $strippedCs
        $hasJobStruct = ($combined -match 'LimitFlags|JOB_OBJECT_EXTENDED_LIMIT_INFORMATION')
        if ($combined -match 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE' -or ($hasJobStruct -and $combined -match '\b0x0*2000\b')) {
            throw 'Runner must NOT enable JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE'
        }

        $res = Wait-BgChild $script:BgA2Repo01
        if ($res.ExitCode -eq 0 -or $res.Stdout -match 'SHOULD_NOT_RUN') {
            throw "Runner failed to fail closed! exit=$($res.ExitCode) out=$($res.Stdout) err=$($res.Stderr)"
        }
        "Negative security pin clean; runner failed closed non-elevated (exit=$($res.ExitCode))"
    }

    Invoke-TestCase -Id 'A6-T2-08' -Name 'Dot-sourcing broker_helper.ps1 leaves caller $runnerPath and $cacheDir untouched' -Body {
        $expectedTopRunner = Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1'
        if ($script:runnerPath -cne $expectedTopRunner) {
            throw "Top-level dot-source of broker_helper.ps1 overwrote `$runnerPath: expected '$expectedTopRunner', got '$($script:runnerPath)'"
        }
        $sentinelRunner = 'C:\Sentinel\CustomRunner.ps1'
        $sentinelCache = 'C:\Sentinel\CustomCache'
        $runnerPath = $sentinelRunner
        $cacheDir = $sentinelCache
        . $helperPath
        if ($runnerPath -cne $sentinelRunner) {
            throw "Dot-sourcing broker_helper.ps1 overwrote caller `$runnerPath: expected '$sentinelRunner', got '$runnerPath'"
        }
        if ($cacheDir -cne $sentinelCache) {
            throw "Dot-sourcing broker_helper.ps1 overwrote caller `$cacheDir: expected '$sentinelCache', got '$cacheDir'"
        }
        'Dot-sourcing broker_helper.ps1 preserved caller $runnerPath and $cacheDir'
    }

    Invoke-TestCase -Id 'A2-T1-09' -Name 'Multi-file helper/*.cs <sha16> hash parity across Node (helperProc.mjs), PS (broker_helper.ps1), and Installer (Install-ElevationRunner.ps1)' -Body {
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) { throw "agy-node.cmd not found at $AgyNodePath" }
        . $installerPath
        $helperProcUrl = ([System.Uri]::new((Join-Path $RepoRoot 'sidecars\broker\helperProc.mjs'))).AbsoluteUri
        $nodeProbe = @"
import { computeHelperSourceSha16 } from '$helperProcUrl';
process.stdout.write(computeHelperSourceSha16($(($helperCsDir | ConvertTo-Json))));
"@
        $nodeProbeFile = Join-Path $tempRoot 'hash_parity.mjs'
        [System.IO.File]::WriteAllText($nodeProbeFile, $nodeProbe, $Utf8NoBom)
        $nr = Invoke-NodeScript -ArgumentList @($nodeProbeFile) -TimeoutMs 15000
        $nodeSha16 = $nr.Stdout.Trim()
        if ($nr.ExitCode -ne 0 -or $nodeSha16 -notmatch '^[0-9a-f]{16}$') {
            throw "Node computeHelperSourceSha16 failed: exit=$($nr.ExitCode) out=$nodeSha16 err=$($nr.Stderr)"
        }

        $sharedDllDir = Get-SharedHelperCacheDir
        $psCache = Join-Path $tempRoot 'parity_ps_cache'
        New-Item -ItemType Directory -Path $psCache -Force | Out-Null
        Get-ChildItem -LiteralPath $sharedDllDir -Filter 'AgentElevation.Helper.*.dll' -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $psCache -Force
        }
        $psBuild = Build-BrokerHelperCache -CacheDir $psCache -HelperDir $helperCsDir
        if (-not $psBuild.ok -or $psBuild.sha16 -cne $nodeSha16) {
            throw "PS/Node helper sha16 mismatch: PS=$($psBuild.sha16) Node=$nodeSha16"
        }

        $sharedExe = Get-SharedHelperExe
        $instDir = Join-Path $tempRoot 'parity_inst_dest'
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Install-HardenedDirectory -Path $instDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        Copy-Item -LiteralPath $sharedExe -Destination $instDir -Force
        $instRes = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)
        $exeName = Split-Path -Leaf $instRes.ExePath
        if ($exeName -cne "AgentElevation.Helper.$nodeSha16.exe") {
            throw "Installer EXE name mismatch: expected AgentElevation.Helper.$nodeSha16.exe, got $exeName"
        }
        "Exact 3-way multi-file <sha16> parity across Node, PS, and Installer: $nodeSha16"
    }

    Invoke-TestCase -Id 'A2-T1-10' -Name 'Non-elevated Install-HelperExecutable: .exe compile, Test-RawSidAclCompliance, stale .exe pruning, running-EXE lock tolerance, and -WhatIf' -Body {
        . $installerPath
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        $instDir = Join-Path $tempRoot 'helper_exe_inst'
        Install-HardenedDirectory -Path $instDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $staleExe = Join-Path $instDir 'AgentElevation.Helper.0000000000000000.exe'
        [System.IO.File]::WriteAllBytes($staleExe, [byte[]](0x4D, 0x5A))

        # -WhatIf dry-run must leave destination untouched
        $whatIfDir = Join-Path $tempRoot 'helper_exe_whatif'
        Install-HardenedDirectory -Path $whatIfDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $null = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $whatIfDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid) -WhatIf
        if (@(Get-ChildItem -LiteralPath $whatIfDir -Filter 'AgentElevation.Helper.*.exe').Count -ne 0) {
            throw 'Install-HelperExecutable -WhatIf created an .exe file'
        }

        $r1 = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)
        if (-not (Test-Path -LiteralPath $r1.ExePath -PathType Leaf)) { throw "Missing compiled helper EXE: $($r1.ExePath)" }
        if (Test-Path -LiteralPath $staleExe) { throw 'Install-HelperExecutable did not prune stale helper EXE' }
        if (-not (Test-RawSidAclCompliance -Path $r1.ExePath -Mode 'ProgramFilesFile' -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid))) {
            throw 'Test-RawSidAclCompliance returned false on installed helper EXE'
        }

        # Locked-file tolerance: run the installed .exe --interactive so Windows holds an image lock, then re-run Install-HelperExecutable
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $r1.ExePath
        $psi.Arguments = '--interactive'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $runningExe = [System.Diagnostics.Process]::Start($psi)
        try {
            Start-Sleep -Milliseconds 300
            if ($runningExe.HasExited) {
                throw "Running helper EXE exited prematurely ($($runningExe.ExitCode)): $($runningExe.StandardError.ReadToEnd())"
            }
            $r2 = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid)
            if ($r2.ExePath -cne $r1.ExePath) { throw 'Idempotent locked rerun returned different ExePath' }
            if (-not (Test-RawSidAclCompliance -Path $r2.ExePath -Mode 'ProgramFilesFile' -AllowedOwnerSids @($currentUserSid) -ExtraTrustedWriteSids @($currentUserSid))) {
                throw 'Test-RawSidAclCompliance failed after locked rerun'
            }
        }
        finally {
            try {
                if (-not $runningExe.HasExited) {
                    $runningExe.StandardInput.WriteLine('{"cmd":"shutdown"}')
                    $runningExe.StandardInput.Close()
                    if (-not $runningExe.WaitForExit(3000)) {
                        $null = & taskkill.exe /F /T /PID $runningExe.Id 2>&1
                        $null = $runningExe.WaitForExit(3000)
                    }
                }
            } catch {}
            $runningExe.Dispose()
        }
        "Verified Install-HelperExecutable compile, ACL compliance, stale pruning, running-EXE lock tolerance, and -WhatIf ($($r1.ExePath))"
    }

    Invoke-TestCase -Id 'A6-T2-09' -Name 'Negative runner.json scanner (types/leading-zero/dup-key/trailing/UTF-8 -> 1204) & --preflight-only zero-System.Web.Extensions/Regex/exit-0' -Body {
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        $pfExe = Get-SharedHelperExe

        # 1. Negative runner.json parser checks via CheckRunner
        $pDir = Join-Path $tempRoot 'manifest_scanner'
        New-Item -ItemType Directory -Path $pDir -Force | Out-Null
        Set-ProtectedAcl -Path $pDir -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $pRun = Join-Path $pDir 'Invoke-ElevatedRunner.ps1'
        $pCs = Join-Path $pDir 'RunnerNative.cs'
        $pMf = Join-Path $pDir 'runner.json'
        [System.IO.File]::WriteAllText($pRun, "# runner v2`r`n", $Utf8Bom)
        [System.IO.File]::WriteAllText($pCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
        $rs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun))
        $cs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))

        # Unknown JSON keys with valid values must still pass
        [System.IO.File]::WriteAllText($pMf, "{`"protocol`":2,`"extra`":{`"arr`":[1,true,false,null,`"x`"]},`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}", $Utf8NoBom)
        $okExtra = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if (-not $okExtra.ok) { throw "Valid runner.json with unknown extra key failed: $($okExtra | ConvertTo-Json -Compress)" }

        $badManifests = @(
            @{ Label = 'malformed'; Bytes = $Utf8NoBom.GetBytes('{not json') },
            @{ Label = 'string-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":`"2`",`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'float-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2.5,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'leading-zero-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":02,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'exponent-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2e0,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'duplicate-key'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"protocol`":2,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'missing-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'missing-runnerSha'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"nativeSha256`":`"$cs`"}") },
            @{ Label = 'missing-nativeSha'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"runnerSha256`":`"$rs`"}") },
            @{ Label = 'trailing-garbage'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"} trailing") },
            @{ Label = 'invalid-utf8'; Bytes = [byte[]](0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x32, 0x7D) }
        )
        foreach ($bm in $badManifests) {
            [System.IO.File]::WriteAllBytes($pMf, $bm.Bytes)
            $res = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($res.ok -or $res.exitCode -ne 1204 -or $res.code -ne 'E_RUNNER_INVALID') {
                throw "runner.json negative case '$($bm.Label)' did not fail closed with 1204: $($res | ConvertTo-Json -Compress)"
            }
        }

        # 2. Fresh-process AppDomain check: PreflightNative.Check must NOT load System.Web.Extensions
        Start-BgA6T209AppDom
        $adRes = Wait-BgChild $script:BgA6T209AppDom
        if ($adRes.ExitCode -ne 0 -or $adRes.Stdout.Trim() -notmatch '\|WEBEXT=False$') {
            throw "PreflightNative.Check loaded System.Web.Extensions or failed: exit=$($adRes.ExitCode) out=$($adRes.Stdout) err=$($adRes.Stderr)"
        }

        # 3. Static comment-stripped check on PreflightNative.cs and Program.cs: zero Regex references
        foreach ($csName in @('PreflightNative.cs', 'Program.cs')) {
            $stripped = Get-CommentStrippedText -Path (Join-Path $helperCsDir $csName) -StripCComments
            if ($stripped -match 'System\.Text\.RegularExpressions|\bRegex\b') {
                throw "$csName must not reference System.Text.RegularExpressions or Regex"
            }
        }

        # 4. --preflight-only exit 0 on valid JSON verdicts (1202/1204/0) & non-zero on bogus CLI flag
        $pfRunCheck = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
        if ($pfRunCheck.ExitCode -ne 0) { throw "--preflight-only exited $($pfRunCheck.ExitCode): $($pfRunCheck.Stderr)" }
        $pfObj = ($pfRunCheck.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
        if ($pfObj.exitCode -notin @(0, 1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
            throw "Unexpected --preflight-only JSON verdict: $($pfRunCheck.Stdout)"
        }

        $badCli = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--bogus-flag') -TimeoutMs 10000
        if ($badCli.ExitCode -eq 0) { throw 'Helper EXE --preflight-only should fail non-zero on unknown CLI flag' }

        "Verified $($badManifests.Count) negative runner.json cases, zero System.Web.Extensions/Regex, exit 0 verdict=$($pfObj.code)"
    }

    # --- REPO INTEGRATION ---

    Invoke-TestCase -Id 'A6-REPO-02' -Name 'Repo BrokerEngine Click1Form & ReminderForm visible under Node windowsHide:true (2 parallel SW_HIDE spawns)' -Body {
        Start-BgA6Repo02
        $dr = Wait-BgChild $script:BgA6Repo02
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

    Invoke-TestCase -Id 'A6-REPO-08' -Name 'Repo AgentElevation.Helper.<sha16>.exe --interactive modal visibility (WS_VISIBLE + WS_EX_TOPMOST) under Node windowsHide:true' -Body {
        Start-BgA6Repo08
        $dr = Wait-BgChild $script:BgA6Repo08
        if ($dr.ExitCode -ne 0) { throw "Helper EXE --interactive visibility driver failed (exit=$($dr.ExitCode)): out=$($dr.Stdout) err=$($dr.Stderr)" }
        $res = (($dr.Stdout.Trim() -split "`r?`n")[-1]) | ConvertFrom-Json -ErrorAction Stop
        $td = ([AgentElevation.PreflightNative]::ProbeSessionState()).ThreadDesktop
        if ($res.kind -eq 'skipped') {
            if ($res.ev.exitCode -ne 1202 -or $res.ev.code -ne 'E_SESSION_NOT_INTERACTIVE') {
                throw "Expected 1202 E_SESSION_NOT_INTERACTIVE on reminder_skipped, got: $($dr.Stdout)"
            }
            if ($td -like 'exebox-*') {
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

    # --- IN-PROCESS UNIT / THEME CHECKS ---
    Invoke-TestCase -Id 'A6-T1-05' -Name 'Real WriteExitCodeFrame -> PumpPipeStreamToEof unchecked((int)code) handles 0xC000013A and 0x80070005' -Body {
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

    Invoke-TestCase -Id 'A6-REPO-06' -Name 'Repo DialogTheme palette resolution, HighContrast precedence, and ABGR AccentColor parsing' -Body {
        $assertColorHex = {
            param([System.Drawing.Color]$Actual, [string]$ExpectedHex, [string]$Label)
            $hex = ('#{0:X2}{1:X2}{2:X2}' -f $Actual.R, $Actual.G, $Actual.B)
            if ($hex -ne $ExpectedHex) { throw "${Label}: expected $ExpectedHex, got $hex" }
            if ($Actual.A -ne 255) { throw "${Label}: expected alpha 255, got $($Actual.A)" }
        }
        $assertColorEq = {
            param([System.Drawing.Color]$Actual, [System.Drawing.Color]$Expected, [string]$Label)
            if ($Actual.ToArgb() -ne $Expected.ToArgb()) { throw "${Label}: expected $($Expected.Name), got $($Actual.Name)" }
        }

        $hc = [AgentElevation.DialogTheme]::FromRegistryValues($true, [int]0, [int]-2852864)
        if ($hc.Mode -ne [AgentElevation.DialogThemeMode]::HighContrast -or $hc.IsDark -or -not $hc.IsHighContrast) {
            throw "HighContrast flags invalid: Mode=$($hc.Mode)"
        }
        & $assertColorEq $hc.FormBackColor ([System.Drawing.SystemColors]::Control) 'HC FormBackColor'
        & $assertColorEq $hc.FormForeColor ([System.Drawing.SystemColors]::ControlText) 'HC FormForeColor'
        & $assertColorEq $hc.PreviewBackColor ([System.Drawing.SystemColors]::Window) 'HC PreviewBackColor'
        & $assertColorEq $hc.PreviewForeColor ([System.Drawing.SystemColors]::WindowText) 'HC PreviewForeColor'
        & $assertColorEq $hc.ReasonAccentColor ([System.Drawing.SystemColors]::Highlight) 'HC ReasonAccentColor'
        & $assertColorEq $hc.ReasonBannerBackColor ([System.Drawing.SystemColors]::Control) 'HC ReasonBannerBackColor'
        & $assertColorEq $hc.TargetSignedForeColor ([System.Drawing.SystemColors]::ControlText) 'HC TargetSignedForeColor'

        foreach ($lightVal in @([int]1, $null, '0', 'invalid')) {
            $lt = [AgentElevation.DialogTheme]::FromRegistryValues($false, $lightVal, $null)
            if ($lt.Mode -ne [AgentElevation.DialogThemeMode]::Light -or $lt.IsDark) { throw "Light fallback failed for '$lightVal'" }
            & $assertColorHex $lt.ReasonAccentColor '#007ACC' 'Light fallback ReasonAccentColor'
            & $assertColorHex $lt.ReasonBannerBackColor '#F0F6FC' 'Light ReasonBannerBackColor'
            & $assertColorHex $lt.ReasonCaptionForeColor '#005FA8' 'Light ReasonCaptionForeColor'
            & $assertColorEq $lt.TargetSignedForeColor ([System.Drawing.Color]::DarkGreen) 'Light TargetSignedForeColor'
            & $assertColorEq $lt.TargetUnsignedForeColor ([System.Drawing.Color]::DarkGoldenrod) 'Light TargetUnsignedForeColor'
        }
        foreach ($badAccent in @($null, [int]0, 'not-a-dword')) {
            $dk = [AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, $badAccent)
            if ($dk.Mode -ne [AgentElevation.DialogThemeMode]::Dark -or -not $dk.IsDark) { throw "Dark flags failed for '$badAccent'" }
            & $assertColorHex $dk.FormBackColor '#202020' 'Dark FormBackColor'
            & $assertColorHex $dk.PreviewBackColor '#1A1A1A' 'Dark PreviewBackColor'
            & $assertColorHex $dk.FormForeColor '#F3F3F3' 'Dark FormForeColor'
            & $assertColorHex $dk.ReasonAccentColor '#4CC2FF' 'Dark fallback ReasonAccentColor'
            & $assertColorHex $dk.ReasonBannerBackColor '#1D2733' 'Dark ReasonBannerBackColor'
            & $assertColorHex $dk.ReasonCaptionForeColor '#60CDFF' 'Dark ReasonCaptionForeColor'
            if ($dk.TargetSignedForeColor.GetBrightness() -lt 0.5 -or $dk.TargetUnsignedForeColor.GetBrightness() -lt 0.5) { throw 'Dark Target colors too dim' }
        }
        & $assertColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, [int]-2852864)).ReasonAccentColor '#0078D4' 'ABGR -2852864'
        & $assertColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]1, [int]0x7F112233)).ReasonAccentColor '#332211' 'ABGR 0x7F112233'
        & $assertColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, [uint32]::Parse('FF334455', [System.Globalization.NumberStyles]::HexNumber))).ReasonAccentColor '#554433' 'ABGR uint32'
        'THEME_PALETTE_OK'
    }

    function Ensure-StaProbes {
        if ($script:StaProbes.Count -eq 2) { return }
        Start-StaProbesAsync
        foreach ($item in $script:BgStaProbes) {
            $r = Wait-BgChild $item.Handle
            $flag = $item.Flag
            $outJson = $item.OutJson
            if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $outJson -PathType Leaf)) {
                throw "Consolidated STA probe (DpiAware=$flag) failed (exit=$($r.ExitCode)): out=$($r.Stdout) err=$($r.Stderr)"
            }
            $data = (Get-Content -LiteralPath $outJson -Raw -Encoding UTF8) | ConvertFrom-Json
            $script:StaProbes[$flag] = [pscustomobject]@{ Data = $data; Stdout = $r.Stdout }
        }
    }
    function Get-StaProbeResult([int]$DpiFlag) {
        Ensure-StaProbes
        return $script:StaProbes[$DpiFlag]
    }

    function Assert-SubCaseOk($ProbeObj, [string]$Key) {
        $sc = $ProbeObj.Data.$Key
        if (-not $sc) { throw "Missing subcase '$Key' in STA probe output" }
        if (-not $sc.ok) { throw "STA subcase '$Key' failed: $($sc.error)" }
        return $sc.data
    }

    Invoke-TestCase -Id 'A6-REPO-03' -Name 'Repo BrokerEngine BuildReminderForm AutoScaleMode.None, Panel scrollHost, 96/144 DPI zero crop, and AutoScroll clamp' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0, 1)) {
            $probe = Get-StaProbeResult $dpiFlag
            $recs = @(Assert-SubCaseOk $probe 'reminderLayout')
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

    Invoke-TestCase -Id 'A6-REPO-04' -Name 'Repo BrokerEngine BuildClick1Form prominent -Reason banner, 96/144 DPI zero overlap, preview >= S(140), and resize' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0, 1)) {
            $probe = Get-StaProbeResult $dpiFlag
            $recs = @(Assert-SubCaseOk $probe 'click1Layout')
            if ($recs.Count -ne 3) { throw "Expected 3 Click1Form records (dpiFlag=$dpiFlag), got $($recs.Count)" }
            foreach ($r in $recs) {
                $tag = "dpi=$($r.dpiScale)/$($r.caseName)"
                if ($r.handleBeforeShow -or $r.autoScaleMode -ne 'None') { throw "${tag}: handle/AutoScaleMode violation" }
                if ($r.caseName -eq 'extreme_scroll' -and -not $r.initial.topScrollAutoScroll) { throw "${tag}: expected topScrollHost.AutoScroll=True" }
                foreach ($snap in @($r.initial, $r.resized)) {
                    $stag = "${tag}/$($snap.phase)"
                    if ($snap.hasLegacyReasonRow) { throw "${stag}: metaPanel still has legacy Reason row" }
                    if ($snap.accentColorHex -ne '#007ACC' -or $snap.contentBgHex -ne '#F0F6FC') { throw "${stag}: unexpected reasonBanner colors" }
                    if (-not $snap.reasonBold -or $snap.reasonPt -lt 10.0) { throw "${stag}: reason font must be bold >= 10pt" }
                    if ($snap.reasonHeight -lt $snap.reasonPrefHeight) { throw "${stag}: reason label cropped" }
                    if ($snap.bannerRect.bottom -gt $snap.metaRect.top -or $snap.topHostRect.bottom -gt $snap.previewRect.top) { throw "${stag}: vertical overlap" }
                    if ($snap.previewHdrMaxW -le 0 -or $snap.previewHdrHeight -lt $snap.previewHdrPrefHeight -or $snap.previewHdrRect.right -gt $snap.clientSize.w) { throw "${stag}: lblPreviewHdr layout violation" }
                    if ($r.caseName -eq 'long_multiline' -and $snap.previewHdrText -notmatch 'truncated above 64 KB') { throw "${stag}: expected truncated header" }
                    if ($r.caseName -eq 'short' -and $snap.previewHdrText -notmatch 'verbatim UTF-8') { throw "${stag}: expected verbatim header" }
                    if ($snap.topHostRect.bottom -gt $snap.previewHdrRect.top -or $snap.previewHdrRect.bottom -gt $snap.previewRect.top) { throw "${stag}: preview header overlap" }
                    if (-not $snap.topScrollAutoScroll -and $snap.metaRect.bottom -gt $snap.previewRect.top) { throw "${stag}: metaPanel overlaps txtPreview" }
                    if ($snap.previewRect.h -lt $r.minPreviewScaled) { throw "${stag}: txtPreview.Height < S(140)" }
                    foreach ($btnName in @('denyRect', 'proceedRect')) {
                        $b = $snap.$btnName
                        if ($b.top -lt $snap.previewRect.bottom -or $b.bottom -gt $snap.clientSize.h -or $b.right -gt $snap.clientSize.w -or $b.x -lt 0) {
                            throw "${stag}: $btnName out of bounds"
                        }
                    }
                }
                if ($r.resized.clientSize.w -lt $r.initial.clientSize.w -and ($r.resized.reasonMaxW -ge $r.initial.reasonMaxW -or $r.resized.previewHdrMaxW -ge $r.initial.previewHdrMaxW)) {
                    throw "${tag}: resize did not shrink wrap widths"
                }
            }
            $allSummaries += ("dpi=$dpiFlag(scale=$($recs[0].dpiScale))")
        }
        "Verified BuildClick1Form prominent -Reason banner across $($allSummaries -join ', ')"
    }

    Invoke-TestCase -Id 'A6-REPO-05' -Name 'Repo BrokerEngine Click1Form click1DeadlineAt on click1_shown and UTC deadline countdown' -Body {
        $probe = Get-StaProbeResult 1
        $res = Assert-SubCaseOk $probe 'click1Countdown'
        if ($res.initCd0 -ne 'No timeout' -or $res.shownCd0 -ne 'No timeout') { throw "Case0 expected 'No timeout', got $($res.initCd0)/$($res.shownCd0)" }
        if ($res.initCd2 -ne 'Auto-cancels in 00:02') { throw "Case2 expected initial 'Auto-cancels in 00:02', got $($res.initCd2)" }

        $events = @()
        foreach ($line in ($probe.Stdout -split "`r?`n")) {
            $t = $line.Trim(); if (-not $t) { continue }
            try { $events += ($t | ConvertFrom-Json) } catch {}
        }
        $shown0 = @($events | Where-Object { $_.event -eq 'click1_shown' -and $_.requestId -eq 'req-countdown-0' })[0]
        if (-not $shown0 -or ($shown0.PSObject.Properties['click1DeadlineAt'] -and $null -ne $shown0.click1DeadlineAt)) {
            throw 'Case0 click1_shown invalid or unexpectedly had click1DeadlineAt'
        }
        $shown2 = @($events | Where-Object { $_.event -eq 'click1_shown' -and $_.requestId -eq 'req-countdown-2s' })[0]
        if (-not $shown2 -or [int64]$shown2.click1DeadlineAt -le 0) { throw 'Case2 missing positive click1DeadlineAt' }

        $deadline = [int64]$shown2.click1DeadlineAt
        if ($deadline -lt ([int64]$res.beforeShowUtcMs + 1800) -or $deadline -gt ([int64]$res.afterShownUtcMs + 2500)) {
            throw "click1DeadlineAt=$deadline outside Form.Shown anchor window"
        }
        $dec2 = @($events | Where-Object { $_.event -eq 'click1_decision' -and $_.requestId -eq 'req-countdown-2s' })[0]
        if (-not $dec2 -or $dec2.decision -ne 'timeout') { throw 'Expected click1_decision=timeout for req-countdown-2s' }
        $delta = [int64]$res.afterTimeoutUtcMs - $deadline
        if ($delta -lt -250 -or $delta -gt 1500) { throw "Timeout closed with delta=${delta}ms vs deadline" }
        $texts = @($res.countdownTexts)
        if ($texts -notcontains 'Auto-cancels in 00:02' -or $texts -notcontains 'Auto-cancels in 00:01' -or $texts[-1] -ne 'Auto-cancels in 00:00') {
            throw "Unexpected countdown progression: [$($texts -join ', ')]"
        }
        "Verified UTC countdown anchor: deadline=$deadline, delta=${delta}ms, [$($texts -join ' -> ')]"
    }

    Invoke-TestCase -Id 'A6-REPO-07' -Name 'Repo Click1Form & ReminderForm Dark/Light/HighContrast styling, Flat buttons, disabled Paint contrast, 1px wrapper, and HandleCreated' -Body {
        Assert-SubCaseOk (Get-StaProbeResult 0) 'themeForms'
    }
    } # end if (-not $OnlySla)

    if (-not $SkipSla) {
        Invoke-TestCase -Id 'A6-REPO-01' -Name 'Repo broker_helper.ps1 -PreflightOnly SLA (<8s), JSON contract, and helper/*.cs loader' -Body {
            $rawHelper = Get-CommentStrippedText -Path $helperPath
            if ($rawHelper -match "Add-Type\s+-TypeDefinition\s+\`$csharp" -or $rawHelper -match "namespace\s+AgentElevation") {
                throw 'broker_helper.ps1 should load sidecars\broker\helper\*.cs instead of embedding inline C# namespaces'
            }

            $warmBin = Get-SharedHelperCacheDir
            $res = Invoke-Child -PsFile $helperPath -PsArgs @('-PreflightOnly', '-RunnerPath', 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1', '-CacheDir', $warmBin) -TimeoutMs 8500
            if ($res.ElapsedMs -ge 8000) {
                throw "broker_helper.ps1 -PreflightOnly took $($res.ElapsedMs) ms (>= 8000 ms hard limit)"
            }
            $line = ($res.Stdout.Trim() -split "`r?`n")[-1]
            $obj = $line | ConvertFrom-Json -ErrorAction Stop
            $td = ([AgentElevation.PreflightNative]::ProbeSessionState()).ThreadDesktop
            if ($td -like 'exebox-*') {
                if ($obj.ok -or $obj.code -ne 'E_SESSION_NOT_INTERACTIVE' -or $obj.exitCode -ne 1202) {
                    throw "Under exebox-* expected 1202 E_SESSION_NOT_INTERACTIVE, got: $line (err=$($res.Stderr))"
                }
            } else {
                if ($obj.code -notin @('OK', 'E_RUNNER_INVALID')) {
                    throw "On Default desktop expected OK or E_RUNNER_INVALID, got: $line"
                }
            }
            "PreflightOnly completed in $($res.ElapsedMs) ms: code=$($obj.code) exit=$($obj.exitCode)"
        }

        Invoke-TestCase -Id 'A6-REPO-09' -Name 'Repo AgentElevation.Helper.<sha16>.exe --preflight-only SLA (<1500ms isolated / <2000ms parallel)' -Body {
            $pfExe = Get-SharedHelperExe
            $slaMs = 1500
            $envSla = 0
            if ([int]::TryParse([string]$env:AE_EXE_PREFLIGHT_SLA_MS, [ref]$envSla) -and $envSla -gt 0) {
                $slaMs = $envSla
            } elseif ($env:AE_PARALLEL_SLA -eq '1') {
                $slaMs = 2000
            }

            $warmRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
            if ($warmRun.ExitCode -ne 0) { throw "Warm --preflight-only exited $($warmRun.ExitCode): $($warmRun.Stderr)" }
            $timedRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
            if ($timedRun.ExitCode -ne 0) { throw "Timed --preflight-only exited $($timedRun.ExitCode): $($timedRun.Stderr)" }
            $pfObj = ($timedRun.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
            if ($pfObj.exitCode -notin @(0, 1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
                throw "Unexpected --preflight-only JSON verdict: $($timedRun.Stdout)"
            }
            if ($timedRun.ElapsedMs -ge $slaMs) {
                throw "Helper EXE --preflight-only took $($timedRun.ElapsedMs) ms (>= $slaMs ms SLA)"
            }
            "Helper EXE --preflight-only completed in $($timedRun.ElapsedMs) ms (< $slaMs ms SLA): code=$($pfObj.code) exit=$($pfObj.exitCode)"
        }
    }
}
finally {
    foreach ($bg in $script:BgChildren.ToArray()) {
        try {
            if (-not $bg.Collected -and $null -ne $bg.Process -and -not $bg.Process.HasExited) {
                $null = & taskkill.exe /F /T /PID $bg.Process.Id 2>&1
            }
        } catch {}
        try { if ($null -ne $bg.Process) { $bg.Process.Dispose() } } catch {}
        if ($bg.TempScript) { Remove-Item -LiteralPath $bg.TempScript -Force -ErrorAction SilentlyContinue }
    }
    foreach ($j in $junctionsToCleanup) {
        if (Test-Path -LiteralPath $j) { try { [System.IO.Directory]::Delete($j, $false) } catch {} }
    }
    foreach ($pd in $protectedDirs) {
        if (Test-Path -LiteralPath $pd) {
            try {
                $dAcl = [System.IO.Directory]::GetAccessControl($pd, [System.Security.AccessControl.AccessControlSections]::Access)
                $dAcl.SetAccessRuleProtection($false, $false)
                $dAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
                [System.IO.Directory]::SetAccessControl($pd, $dAcl)
            } catch {}
        }
    }
    if (Test-Path -LiteralPath $tempRoot) {
        if (Get-Command Remove-DirectoryTreeNoFollow -ErrorAction SilentlyContinue) {
            Remove-DirectoryTreeNoFollow -Path $tempRoot
        }
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit (Complete-TestModule -Module 'Test-ManifestAndSecurity.ps1' -JsonReport $JsonReport)
