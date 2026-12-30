<#
.SYNOPSIS
Area 6 (Click-1 Modals, DPI-aware): Click1Form DPI-aware (144 DPI) STA layout
and click1DeadlineAt UTC deadline countdown.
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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-modals-c1dpi-'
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
    [int]$DpiAware = 1,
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

$subResults = [ordered]@{ dpiAware = ($DpiAware -ne 0); dpiScale = $dpiScale }

Invoke-StaSubCase $subResults 'click1Layout' {
    Get-Click1LayoutSnapshots -DpiScale $dpiScale -MinPreviewScaled $minPreviewScaled
}

Invoke-StaSubCase $subResults 'click1Countdown' {
    $engine0 = New-ModalStubEngine
    $req0 = New-Object AgentElevation.BrokerRequestData
    $req0.RequestId = 'req-countdown-0'; $req0.Reason = 'Zero timeout check'; $req0.WorkDir = 'C:\Windows'
    $req0.ManifestSha256 = '0123456789abcdef' * 4; $req0.Click1TimeoutSeconds = 0; $req0.ScriptPreview = 'Write-Output 0'
    $form0 = $engine0.BuildClick1Form($req0)
    $lblCd0 = @((Get-ControlDescendants $form0) | Where-Object { $_.Name -eq 'lblCountdown' })[0]
    $initCd0 = $lblCd0.Text
    $script:shownCd0 = $null
    Invoke-ModalShown $form0 12000 { $script:shownCd0 = $lblCd0.Text }

    $engine2 = New-ModalStubEngine
    $req2 = New-Object AgentElevation.BrokerRequestData
    $req2.RequestId = 'req-countdown-2s'; $req2.Reason = '2s UTC countdown check'; $req2.WorkDir = 'C:\Windows'
    $req2.ManifestSha256 = 'fedcba9876543210' * 4; $req2.Click1TimeoutSeconds = 2; $req2.ScriptPreview = 'Write-Output 2'
    $form2 = $engine2.BuildClick1Form($req2)
    $lblCd2 = @((Get-ControlDescendants $form2) | Where-Object { $_.Name -eq 'lblCountdown' })[0]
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

[System.IO.File]::WriteAllText($OutJsonPath, ($subResults | ConvertTo-Json -Depth 9), (New-Object System.Text.UTF8Encoding($false)))
'@

    function Start-StaProbesAsync {
        if ($null -ne $script:BgStaProbes -or $script:StaProbes.Count -eq 1) { return }
        $script:BgStaProbes = Start-ModalStaProbeBatch -Context $ctx -ProbeScriptPath $staProbePs1 -ProbeScriptCode $staProbeCode `
            -HelperPath $helperPath -ModalHelpersPath $modalHelpersPath -TempRoot $tempRoot -OutPrefix 'sta_c1_probe' -DpiFlags @(1)
    }

    function Get-StaProbeResult([int]$DpiFlag) {
        Start-StaProbesAsync
        Wait-ModalStaProbesReady -Context $ctx -BgProbes $script:BgStaProbes -StaProbes $script:StaProbes -ProbeLabel 'Click1'
        return $script:StaProbes[$DpiFlag]
    }

    Start-StaProbesAsync

    Invoke-TestCase -Id 'A6-REPO-04B' -Name 'Repo BrokerEngine BuildClick1Form prominent -Reason banner (DPI-aware / DpiAware=1), zero overlap, preview >= S(140), and resize' -Body {
        $allSummaries = @()
        foreach ($dpiFlag in @(1)) {
            $allSummaries += (Assert-Click1LayoutProbe -ProbeObj (Get-StaProbeResult $dpiFlag) -DpiFlag $dpiFlag)
        }
        "Verified BuildClick1Form prominent -Reason banner across $($allSummaries -join ', ')"
    }

    Invoke-TestCase -Id 'A6-REPO-05' -Name 'Repo BrokerEngine Click1Form click1DeadlineAt on click1_shown and UTC deadline countdown' -Body {
        $probe = Get-StaProbeResult 1
        $res = Confirm-StaSubCaseOk -ProbeObj $probe -Key 'click1Countdown'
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

    Invoke-RegisteredTestCases -Salt 'Test-BrokerModalsClick1Dpi'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-BrokerModalsClick1Dpi.ps1' -JsonReport $JsonReport)
