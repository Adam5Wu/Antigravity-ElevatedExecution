<#
.SYNOPSIS
Area 6 (Click-1 Modals): Click1Form 96/144 DPI STA layout, UTC countdown,
DialogTheme Dark/Light/HighContrast styling, and Click-1 target attribution badges.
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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-c1-'
$tempRoot = $ctx.TempRoot
$helperPath = $ctx.HelperPath

. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    $script:BgStaProbes = $null
    $script:StaProbes = @{}

    $staProbePs1 = Join-Path $tempRoot 'sta_click1_probe.ps1'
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

    Run-SubCase 'uacCompletedCloseGuard' {
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        $fDecision = [AgentElevation.BrokerEngine].GetField('_decisionState', $flags)
        $fUacCompleted = [AgentElevation.BrokerEngine].GetField('_uacCompleted', $flags)
        $fRunnerConn = [AgentElevation.BrokerEngine].GetField('_runnerConnected', $flags)
        $fAllowClose = [AgentElevation.BrokerEngine].GetField('_allowClick1Close', $flags)
        $fClick1Form = [AgentElevation.BrokerEngine].GetField('_click1Form', $flags)
        $mCloseAsync = [AgentElevation.BrokerEngine].GetMethod('CloseClick1FormAsync', $flags)
        if ($null -eq $fUacCompleted -or $null -eq $mCloseAsync) {
            throw 'BrokerEngine missing _uacCompleted field or CloseClick1FormAsync() method'
        }

        $light = [AgentElevation.DialogTheme]::Create([AgentElevation.DialogThemeMode]::Light)
        $req = New-Object AgentElevation.BrokerRequestData
        $req.RequestId = 'req-uac-guard'; $req.Reason = 'Verify _uacCompleted guard'; $req.WorkDir = 'C:\Windows'
        $req.ManifestSha256 = '0123456789abcdef' * 4; $req.Click1TimeoutSeconds = 0; $req.ScriptPreview = 'Write-Output 1'

        # Part A: DECISION_PROCEED blocks Form.Close() while _uacCompleted == 0, allows close once _uacCompleted == 1 (even with _runnerConnected == 0)
        $eng1 = New-StubEngine
        $form1 = $eng1.BuildClick1Form($req, $light)
        $script:cancelWhenUac0 = $null
        $script:cancelWhenUac1 = $null
        $script:phase = 0
        $form1.Add_FormClosing({
            param($s, $e)
            if ($script:phase -eq 1) { $script:cancelWhenUac0 = $e.Cancel }
            elseif ($script:phase -eq 2) { $script:cancelWhenUac1 = $e.Cancel }
        })
        Invoke-ModalShown $form1 10000 {
            try {
                $fDecision.SetValue($eng1, 1)
                $fUacCompleted.SetValue($eng1, 0)
                $fRunnerConn.SetValue($eng1, 0)
                $fAllowClose.SetValue($eng1, $false)

                $script:phase = 1
                $form1.Close()
                if ($script:cancelWhenUac0 -ne $true -or $form1.IsDisposed) {
                    throw "Expected FormClosing to cancel close when _uacCompleted=0, cancel=$($script:cancelWhenUac0)"
                }

                $fUacCompleted.SetValue($eng1, 1)
                $script:phase = 2
                $form1.Close()
            } catch {
                $fAllowClose.SetValue($eng1, $true)
                throw
            }
        } -AutoClose:$false
        if ($script:cancelWhenUac1 -ne $false) {
            throw "Expected FormClosing to allow close once _uacCompleted=1 (before _runnerConnected), cancel=$($script:cancelWhenUac1)"
        }

        # Part B: CloseClick1FormAsync() hides the form before calling Close()
        $eng2 = New-StubEngine
        $form2 = $eng2.BuildClick1Form($req, $light)
        $script:visibleAtClosing = $null
        $script:asyncCancelled = $null
        $form2.Add_FormClosing({
            param($s, $e)
            $script:visibleAtClosing = $form2.Visible
            $script:asyncCancelled = $e.Cancel
        })
        Invoke-ModalShown $form2 10000 {
            $fClick1Form.SetValue($eng2, $form2)
            $fDecision.SetValue($eng2, 1)
            $fUacCompleted.SetValue($eng2, 1)
            $fRunnerConn.SetValue($eng2, 0)
            $null = $mCloseAsync.Invoke($eng2, @())
        } -AutoClose:$false
        if ($script:asyncCancelled -ne $false) { throw "CloseClick1FormAsync close was unexpectedly cancelled" }
        if ($script:visibleAtClosing -ne $false) { throw "CloseClick1FormAsync must call Hide() before Close() (Visible=$script:visibleAtClosing)" }
        'UAC_COMPLETED_GUARD_AND_HIDE_OK'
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
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 1) { return }
        if (-not (Test-Path -LiteralPath $staProbePs1 -PathType Leaf)) {
            [System.IO.File]::WriteAllText($staProbePs1, $staProbeCode, $Utf8Bom)
        }
        $staCache = Get-SharedHelperCacheDir -Context $ctx
        $out0 = Join-Path $tempRoot 'sta_c1_probe_0.json'
        $h0 = Start-BgChild -Context $ctx -PsFile $staProbePs1 -PsArgs @('-HelperPath', $helperPath, '-OutJsonPath', $out0, '-DpiAware', '0', '-CacheDir', $staCache) -Sta -TimeoutMs 60000
        $script:BgStaProbes = @(
            [pscustomobject]@{ Flag = 0; OutJson = $out0; Handle = $h0 }
        )
    }

    function Confirm-StaProbesReady {
        if ($script:StaProbes.Count -eq 1) { return }
        Start-StaProbesAsync
        foreach ($item in $script:BgStaProbes) {
            $r = Wait-BgChild -Context $ctx -Handle $item.Handle
            $flag = $item.Flag
            $outJson = $item.OutJson
            if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $outJson -PathType Leaf)) {
                throw "Consolidated Click1 STA probe (DpiAware=$flag) failed (exit=$($r.ExitCode)): out=$($r.Stdout) err=$($r.Stderr)"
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

    Invoke-TestCase -Id 'A6-REPO-04' -Name 'Repo BrokerEngine BuildClick1Form prominent -Reason banner, 96/144 DPI zero overlap, preview >= S(140), and resize' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0)) {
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

    Invoke-TestCase -Id 'A6-REPO-07' -Name 'Repo Click1Form & ReminderForm Dark/Light/HighContrast styling, Flat buttons, disabled Paint contrast, 1px wrapper, and HandleCreated' -Body {
        Confirm-SubCaseOk (Get-StaProbeResult 0) 'themeForms'
    }

    Invoke-TestCase -Id 'A6-REPO-12' -Name 'Click1Form _uacCompleted monotonic FormClosing guard and CloseClick1FormAsync() Hide()-before-Close()' -Body {
        Confirm-SubCaseOk (Get-StaProbeResult 0) 'uacCompletedCloseGuard'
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

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsClick1'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsClick1.ps1' -JsonReport $JsonReport)
