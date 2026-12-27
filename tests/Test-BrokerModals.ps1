<#
.SYNOPSIS
Area 6 (part 2): WinForms Click-1 & Reminder visibility under Node SW_HIDE,
consolidated 96/144 DPI STA layout/countdown/theme probes, unchecked uint32 framing,
and Click-1 ScriptText neutral attribution / ScriptFile publisher styling checks.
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
. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-'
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

try {
    $script:BgA6Repo02 = $null
    $script:BgA6Repo08 = $null
    $script:BgStaProbes = $null
    $script:StaProbes = @{}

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

    function Start-StaProbesAsync {
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 2) { return }
        if (-not (Test-Path -LiteralPath $staProbePs1 -PathType Leaf)) {
            [System.IO.File]::WriteAllText($staProbePs1, $staProbeCode, $Utf8Bom)
        }
        $staCache = Get-SharedHelperCacheDir -Context $ctx
        $out0 = Join-Path $tempRoot 'sta_probe_0.json'
        $out1 = Join-Path $tempRoot 'sta_probe_1.json'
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

    function Start-BgA6Repo08 {
        if ($null -ne $script:BgA6Repo08) { return }
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        $helperExe = Get-SharedHelperExe -Context $ctx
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
        $nl = Get-NodeLaunchSpec -Context $ctx
        $script:BgA6Repo08 = Start-BgChild -Context $ctx -FilePath $nl.FilePath -ArgumentList @($driverMjs, $helperExe, $probeWinPs, $probeWinDll) -Env $nl.Env -TimeoutMs 45000
    }

    function Confirm-StaProbesReady {
        if ($script:StaProbes.Count -eq 2) { return }
        Start-StaProbesAsync
        foreach ($item in $script:BgStaProbes) {
            $r = Wait-BgChild -Context $ctx -Handle $item.Handle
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
        Confirm-StaProbesReady
        return $script:StaProbes[$DpiFlag]
    }

    function Confirm-SubCaseOk($ProbeObj, [string]$Key) {
        $sc = $ProbeObj.Data.$Key
        if (-not $sc) { throw "Missing subcase '$Key' in STA probe output" }
        if (-not $sc.ok) { throw "STA subcase '$Key' failed: $($sc.error)" }
        return $sc.data
    }

    # Kick off background visibility + STA probes immediately
    Start-StaProbesAsync
    Start-BgA6Repo08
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
        $confirmColorHex = {
            param([System.Drawing.Color]$Actual, [string]$ExpectedHex, [string]$Label)
            $hex = ('#{0:X2}{1:X2}{2:X2}' -f $Actual.R, $Actual.G, $Actual.B)
            if ($hex -ne $ExpectedHex) { throw "${Label}: expected $ExpectedHex, got $hex" }
            if ($Actual.A -ne 255) { throw "${Label}: expected alpha 255, got $($Actual.A)" }
        }
        $confirmColorEq = {
            param([System.Drawing.Color]$Actual, [System.Drawing.Color]$Expected, [string]$Label)
            if ($Actual.ToArgb() -ne $Expected.ToArgb()) { throw "${Label}: expected $($Expected.Name), got $($Actual.Name)" }
        }

        $hc = [AgentElevation.DialogTheme]::FromRegistryValues($true, [int]0, [int]-2852864)
        if ($hc.Mode -ne [AgentElevation.DialogThemeMode]::HighContrast -or $hc.IsDark -or -not $hc.IsHighContrast) {
            throw "HighContrast flags invalid: Mode=$($hc.Mode)"
        }
        & $confirmColorEq $hc.FormBackColor ([System.Drawing.SystemColors]::Control) 'HC FormBackColor'
        & $confirmColorEq $hc.FormForeColor ([System.Drawing.SystemColors]::ControlText) 'HC FormForeColor'
        & $confirmColorEq $hc.PreviewBackColor ([System.Drawing.SystemColors]::Window) 'HC PreviewBackColor'
        & $confirmColorEq $hc.PreviewForeColor ([System.Drawing.SystemColors]::WindowText) 'HC PreviewForeColor'
        & $confirmColorEq $hc.ReasonAccentColor ([System.Drawing.SystemColors]::Highlight) 'HC ReasonAccentColor'
        & $confirmColorEq $hc.ReasonBannerBackColor ([System.Drawing.SystemColors]::Control) 'HC ReasonBannerBackColor'
        & $confirmColorEq $hc.TargetSignedForeColor ([System.Drawing.SystemColors]::ControlText) 'HC TargetSignedForeColor'

        foreach ($lightVal in @([int]1, $null, '0', 'invalid')) {
            $lt = [AgentElevation.DialogTheme]::FromRegistryValues($false, $lightVal, $null)
            if ($lt.Mode -ne [AgentElevation.DialogThemeMode]::Light -or $lt.IsDark) { throw "Light fallback failed for '$lightVal'" }
            & $confirmColorHex $lt.ReasonAccentColor '#007ACC' 'Light fallback ReasonAccentColor'
            & $confirmColorHex $lt.ReasonBannerBackColor '#F0F6FC' 'Light ReasonBannerBackColor'
            & $confirmColorHex $lt.ReasonCaptionForeColor '#005FA8' 'Light ReasonCaptionForeColor'
            & $confirmColorEq $lt.TargetSignedForeColor ([System.Drawing.Color]::DarkGreen) 'Light TargetSignedForeColor'
            & $confirmColorEq $lt.TargetUnsignedForeColor ([System.Drawing.Color]::DarkGoldenrod) 'Light TargetUnsignedForeColor'
        }
        foreach ($badAccent in @($null, [int]0, 'not-a-dword')) {
            $dk = [AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, $badAccent)
            if ($dk.Mode -ne [AgentElevation.DialogThemeMode]::Dark -or -not $dk.IsDark) { throw "Dark flags failed for '$badAccent'" }
            & $confirmColorHex $dk.FormBackColor '#202020' 'Dark FormBackColor'
            & $confirmColorHex $dk.PreviewBackColor '#1A1A1A' 'Dark PreviewBackColor'
            & $confirmColorHex $dk.FormForeColor '#F3F3F3' 'Dark FormForeColor'
            & $confirmColorHex $dk.ReasonAccentColor '#4CC2FF' 'Dark fallback ReasonAccentColor'
            & $confirmColorHex $dk.ReasonBannerBackColor '#1D2733' 'Dark ReasonBannerBackColor'
            & $confirmColorHex $dk.ReasonCaptionForeColor '#60CDFF' 'Dark ReasonCaptionForeColor'
            if ($dk.TargetSignedForeColor.GetBrightness() -lt 0.5 -or $dk.TargetUnsignedForeColor.GetBrightness() -lt 0.5) { throw 'Dark Target colors too dim' }
        }
        & $confirmColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, [int]-2852864)).ReasonAccentColor '#0078D4' 'ABGR -2852864'
        & $confirmColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]1, [int]0x7F112233)).ReasonAccentColor '#332211' 'ABGR 0x7F112233'
        & $confirmColorHex ([AgentElevation.DialogTheme]::FromRegistryValues($false, [int]0, [uint32]::Parse('FF334455', [System.Globalization.NumberStyles]::HexNumber))).ReasonAccentColor '#554433' 'ABGR uint32'
        'THEME_PALETTE_OK'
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

    Invoke-TestCase -Id 'A6-REPO-04' -Name 'Repo BrokerEngine BuildClick1Form prominent -Reason banner, 96/144 DPI zero overlap, preview >= S(140), and resize' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0, 1)) {
            $probe = Get-StaProbeResult $dpiFlag
            $recs = @(Confirm-SubCaseOk $probe 'click1Layout')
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
        $res = Confirm-SubCaseOk $probe 'click1Countdown'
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
        Confirm-SubCaseOk (Get-StaProbeResult 0) 'themeForms'
    }

    Invoke-TestCase -Id 'A6-REPO-11' -Name 'Click-1 ScriptText neutral attribution (no TargetSignedForeColor) and ScriptFile signed/untrusted/unsigned badge styling' -Body {
        $engine = New-BrokerEngine -PreflightResult ([AgentElevation.PreflightResult]::Pass('Click1 attribution check')) -UacExitCode 1223
        $findBadge = {
            param([System.Windows.Forms.Control]$Root)
            foreach ($ch in $Root.Controls) {
                if ($ch -is [System.Windows.Forms.Label] -and $ch.Name -eq 'metaVal_2') { return $ch }
                $sub = & $findBadge $ch
                if ($null -ne $sub) { return $sub }
            }
            return $null
        }

        $d = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        $d['requestId'] = 'req-scripttext-attr'
        $d['mode'] = 'ScriptText'
        $d['callerPlugin'] = 'cached-ram-build'
        $d['reason'] = 'Provision RAMDisk'
        $d['workDir'] = 'C:\Windows'
        $d['scriptPreview'] = 'Write-Output 1'
        $reqText = [AgentElevation.BrokerEngine]::ParseRequestData($d)
        if ($reqText.Mode -cne 'ScriptText' -or $reqText.CallerPlugin -cne 'cached-ram-build') {
            throw "ParseRequestData lost Mode/CallerPlugin: $($reqText.Mode)/$($reqText.CallerPlugin)"
        }

        $themes = @(
            [AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Light),
            [AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Dark),
            [AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::HighContrast)
        )
        foreach ($theme in $themes) {
            $fText = $engine.BuildClick1Form($reqText, $theme)
            try {
                $lbl = & $findBadge $fText
                if ($null -eq $lbl) { throw 'Missing Target attribution label on ScriptText Click1Form' }
                if ($lbl.Text -cne 'Unsigned script text, requested by cached-ram-build') {
                    throw "Unexpected ScriptText label: $($lbl.Text)"
                }
                if ($lbl.ForeColor.ToArgb() -ne $theme.FormForeColor.ToArgb()) {
                    throw "ScriptText badge ($($theme.Mode)) must use neutral FormForeColor, got $($lbl.ForeColor)"
                }
                if (-not $theme.IsHighContrast -and ($lbl.ForeColor.ToArgb() -eq $theme.TargetSignedForeColor.ToArgb() -or $lbl.ForeColor.ToArgb() -eq $theme.TargetUnsignedForeColor.ToArgb())) {
                    throw "ScriptText badge ($($theme.Mode)) must NOT use TargetSignedForeColor or TargetUnsignedForeColor"
                }
            } finally { $fText.Dispose() }
        }

        # ScriptFile with untrusted signature must get TargetUnsignedForeColor (not green signed color)
        $dark = $themes[1]
        $reqUntrusted = New-Object AgentElevation.BrokerRequestData
        $reqUntrusted.RequestId = 'req-untrusted-file'
        $reqUntrusted.Mode = 'ScriptFile'
        $reqUntrusted.CallerPlugin = 'elevated-exec'
        $reqUntrusted.Reason = 'Verify untrusted publisher badge'
        $reqUntrusted.WorkDir = 'C:\Windows'
        $reqUntrusted.HasTargetMeta = $true
        $reqUntrusted.TargetPath = 'C:\Tools\bad.ps1'
        $reqUntrusted.TargetSubsystem = 'PS1'
        $reqUntrusted.TargetPublisher = 'Untrusted signature (HashMismatch)'
        $reqUntrusted.ScriptPreview = 'Write-Output 1'
        $fBad = $engine.BuildClick1Form($reqUntrusted, $dark)
        try {
            $lblBad = & $findBadge $fBad
            if ($lblBad.ForeColor.ToArgb() -ne $dark.TargetUnsignedForeColor.ToArgb()) {
                throw "Untrusted ScriptFile publisher must use TargetUnsignedForeColor, got $($lblBad.ForeColor)"
            }
        } finally { $fBad.Dispose() }

        $reqTrusted = New-Object AgentElevation.BrokerRequestData
        $reqTrusted.RequestId = 'req-trusted-file'
        $reqTrusted.Mode = 'ScriptFile'
        $reqTrusted.CallerPlugin = 'elevated-exec'
        $reqTrusted.Reason = 'Verify valid publisher badge'
        $reqTrusted.WorkDir = 'C:\Windows'
        $reqTrusted.HasTargetMeta = $true
        $reqTrusted.TargetPath = 'C:\Tools\good.ps1'
        $reqTrusted.TargetSubsystem = 'PS1'
        $reqTrusted.TargetPublisher = 'CN=Example Corp'
        $reqTrusted.ScriptPreview = 'Write-Output 1'
        $fGood = $engine.BuildClick1Form($reqTrusted, $dark)
        try {
            $lblGood = & $findBadge $fGood
            if ($lblGood.ForeColor.ToArgb() -ne $dark.TargetSignedForeColor.ToArgb()) {
                throw "Signed ScriptFile publisher must use TargetSignedForeColor, got $($lblGood.ForeColor)"
            }
        } finally { $fGood.Dispose() }

        'Verified neutral ScriptText Click-1 attribution across all themes and signed vs untrusted ScriptFile publisher styling'
    }

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModals'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModals.ps1' -JsonReport $JsonReport)
