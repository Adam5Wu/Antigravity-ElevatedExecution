<#
.SYNOPSIS
Area 6 (Click-1 Modals, 96 DPI): DialogTheme palette resolution, Click1Form 96 DPI STA layout,
Dark/Light/HighContrast styling, _uacCompleted close guard, and Click-1 target attribution badges.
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
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force
$modalHelpersPath = Join-Path $PSScriptRoot 'lib\ModalTestHelpers.ps1'
. $modalHelpersPath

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
    [Parameter(Mandatory = $true)][string]$ModalHelpersPath,
    [Parameter(Mandatory = $true)][string]$OutJsonPath,
    [int]$DpiAware = 0,
    [string]$CacheDir = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. $HelperPath
Initialize-BrokerHelperTypes -CacheDir $CacheDir
. $ModalHelpersPath
if ($DpiAware -ne 0) {
    [AgentElevation.BrokerEngine]::EnsureDpiAwareness()
}

$dpiScale = [double][AgentElevation.BrokerEngine]::GetSystemDpiScale()
$minPreviewScaled = [int][Math]::Ceiling(140 * $dpiScale)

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

$subResults = [ordered]@{ dpiAware = ($DpiAware -ne 0); dpiScale = $dpiScale }

Invoke-StaSubCase $subResults 'click1Layout' {
    Get-Click1LayoutSnapshots -DpiScale $dpiScale -MinPreviewScaled $minPreviewScaled
}

Invoke-StaSubCase $subResults 'themeForms' {
    $engine = New-ModalStubEngine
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
            $all1 = Get-ControlDescendants $f1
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
            $lblBadgeU = @((Get-ControlDescendants $fUns) | Where-Object { $_.Name -eq 'metaVal_2' })[0]
            if ($t.IsDark) { Assert-ColorHex $lblBadgeU.ForeColor '#FBBF24' "$($spec.Name) unsigned badge" $false }
            elseif ($t.IsHighContrast) { Assert-ColorEq $lblBadgeU.ForeColor ([System.Drawing.SystemColors]::ControlText) 'HC unsigned badge' }
            else { Assert-ColorEq $lblBadgeU.ForeColor ([System.Drawing.Color]::DarkGoldenrod) 'Light unsigned badge' }
        } finally { $fUns.Dispose() }

        $rf = $engine.BuildReminderForm('Active task summary', 2, $t)
        try {
            if ($rf.IsHandleCreated) { throw "$($spec.Name) ReminderForm created handle prematurely" }
            $allR = Get-ControlDescendants $rf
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

Invoke-StaSubCase $subResults 'uacCompletedCloseGuard' {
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
    $eng1 = New-ModalStubEngine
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
    $eng2 = New-ModalStubEngine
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

[System.IO.File]::WriteAllText($OutJsonPath, ($subResults | ConvertTo-Json -Depth 9), (New-Object System.Text.UTF8Encoding($false)))
'@

    function Start-StaProbesAsync {
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 1) { return }
        $script:BgStaProbes = Start-ModalStaProbeBatch -Context $ctx -ProbeScriptPath $staProbePs1 -ProbeScriptCode $staProbeCode `
            -HelperPath $helperPath -ModalHelpersPath $modalHelpersPath -TempRoot $tempRoot -OutPrefix 'sta_c1_probe' -DpiFlags @(0)
    }

    function Get-StaProbeResult([int]$DpiFlag) {
        Start-StaProbesAsync
        Wait-ModalStaProbesReady -Context $ctx -BgProbes $script:BgStaProbes -StaProbes $script:StaProbes -ProbeLabel 'Click1'
        return $script:StaProbes[$DpiFlag]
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

    Invoke-TestCase -Id 'A6-REPO-04' -Name 'Repo BrokerEngine BuildClick1Form prominent -Reason banner (96 DPI / DpiAware=0), zero overlap, preview >= S(140), and resize' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(0)) {
            $allSummaries += (Assert-Click1LayoutProbe -ProbeObj (Get-StaProbeResult $dpiFlag) -DpiFlag $dpiFlag)
        }
        "Verified BuildClick1Form prominent -Reason banner across $($allSummaries -join ', ')"
    }

    Invoke-TestCase -Id 'A6-REPO-07' -Name 'Repo Click1Form & ReminderForm Dark/Light/HighContrast styling, Flat buttons, disabled Paint contrast, 1px wrapper, and HandleCreated' -Body {
        Confirm-StaSubCaseOk -ProbeObj (Get-StaProbeResult 0) -Key 'themeForms'
    }

    Invoke-TestCase -Id 'A6-REPO-12' -Name 'Click1Form _uacCompleted monotonic FormClosing guard and CloseClick1FormAsync() Hide()-before-Close()' -Body {
        Confirm-StaSubCaseOk -ProbeObj (Get-StaProbeResult 0) -Key 'uacCompletedCloseGuard'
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
