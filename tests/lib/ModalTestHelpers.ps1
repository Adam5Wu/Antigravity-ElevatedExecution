<#
.SYNOPSIS
Shared STA WinForms modal probe, layout measurement, and assertion helpers for BrokerModals test suites.
#>
Set-StrictMode -Version Latest

function New-ModalStubEngine {
    New-BrokerEngine `
        -PreflightResult ([AgentElevation.PreflightResult]::Pass('STA probe')) `
        -UacExitCode 1223
}

function Get-ControlDescendants {
    param([Parameter(Mandatory = $true)][System.Windows.Forms.Control]$Root)

    $list = New-Object 'System.Collections.Generic.List[System.Windows.Forms.Control]'
    foreach ($ch in $Root.Controls) {
        $list.Add($ch)
        foreach ($sub in (Get-ControlDescendants $ch)) { $list.Add($sub) }
    }
    return $list
}

function Get-ClientBoundsInForm {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory = $true)][System.Windows.Forms.Control]$Ctrl
    )

    $scr = $Ctrl.Parent.RectangleToScreen($Ctrl.Bounds)
    $cli = $Form.RectangleToClient($scr)
    [ordered]@{ x = $cli.X; y = $cli.Y; w = $cli.Width; h = $cli.Height; top = $cli.Top; bottom = $cli.Bottom; right = $cli.Right }
}

function Invoke-ModalShown {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory = $true)][int]$TimeoutMs,
        [Parameter(Mandatory = $true)][scriptblock]$OnShown,
        [bool]$AutoClose = $true
    )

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

function Invoke-StaSubCase {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Results,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )

    try {
        $data = & $Body
        $Results[$Key] = [ordered]@{ ok = $true; data = $data }
    }
    catch {
        $Results[$Key] = [ordered]@{ ok = $false; error = $_.Exception.Message }
    }
}

function Get-Click1LayoutSnapshots {
    param(
        [Parameter(Mandatory = $true)][double]$DpiScale,
        [Parameter(Mandatory = $true)][int]$MinPreviewScaled
    )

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
        $engine = New-ModalStubEngine
        $form = $engine.BuildClick1Form($c.Req, $lightTheme)
        $handleBeforeShow = $form.IsHandleCreated
        $measure = {
            param([string]$Phase)
            $form.PerformLayout(); [System.Windows.Forms.Application]::DoEvents()
            $all = Get-ControlDescendants $form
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
            caseName = $c.Name; dpiScale = $DpiScale; minPreviewScaled = $MinPreviewScaled
            handleBeforeShow = $handleBeforeShow; autoScaleMode = $form.AutoScaleMode.ToString()
            initial = $script:initSnap; resized = $script:minSnap
        }
    }
    return , $records
}

function Start-ModalStaProbeBatch {
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$ProbeScriptPath,
        [Parameter(Mandatory = $true)][string]$ProbeScriptCode,
        [Parameter(Mandatory = $true)][string]$HelperPath,
        [Parameter(Mandatory = $true)][string]$ModalHelpersPath,
        [Parameter(Mandatory = $true)][string]$TempRoot,
        [Parameter(Mandatory = $true)][string]$OutPrefix,
        [Parameter(Mandatory = $true)][int[]]$DpiFlags,
        [int]$TimeoutMs = 60000
    )

    if (-not (Test-Path -LiteralPath $ProbeScriptPath -PathType Leaf)) {
        [System.IO.File]::WriteAllText($ProbeScriptPath, $ProbeScriptCode, (New-Object System.Text.UTF8Encoding($true)))
    }
    $staCache = Get-SharedHelperCacheDir -Context $Context
    $probes = New-Object 'System.Collections.Generic.List[object]'
    foreach ($flag in $DpiFlags) {
        $outJson = Join-Path $TempRoot "${OutPrefix}_$flag.json"
        $h = Start-BgChild -Context $Context -PsFile $ProbeScriptPath -PsArgs @(
            '-HelperPath', $HelperPath,
            '-ModalHelpersPath', $ModalHelpersPath,
            '-OutJsonPath', $outJson,
            '-DpiAware', [string]$flag,
            '-CacheDir', $staCache
        ) -Sta -TimeoutMs $TimeoutMs
        $probes.Add([pscustomobject]@{ Flag = $flag; OutJson = $outJson; Handle = $h }) | Out-Null
    }
    return , $probes.ToArray()
}

function Wait-ModalStaProbesReady {
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][object[]]$BgProbes,
        [Parameter(Mandatory = $true)][hashtable]$StaProbes,
        [Parameter(Mandatory = $true)][string]$ProbeLabel
    )

    foreach ($item in $BgProbes) {
        $flag = $item.Flag
        if ($StaProbes.ContainsKey($flag)) { continue }
        $r = Wait-BgChild -Context $Context -Handle $item.Handle
        $outJson = $item.OutJson
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $outJson -PathType Leaf)) {
            throw "Consolidated $ProbeLabel STA probe (DpiAware=$flag) failed (exit=$($r.ExitCode)): out=$($r.Stdout) err=$($r.Stderr)"
        }
        $data = (Get-Content -LiteralPath $outJson -Raw -Encoding UTF8) | ConvertFrom-Json
        $StaProbes[$flag] = [pscustomobject]@{ Data = $data; Stdout = $r.Stdout }
    }
}

function Confirm-StaSubCaseOk {
    param(
        [Parameter(Mandatory = $true)]$ProbeObj,
        [Parameter(Mandatory = $true)][string]$Key
    )

    $sc = $ProbeObj.Data.$Key
    if (-not $sc) { throw "Missing subcase '$Key' in STA probe output" }
    if (-not $sc.ok) { throw "STA subcase '$Key' failed: $($sc.error)" }
    return $sc.data
}

function Assert-Click1LayoutProbe {
    param(
        [Parameter(Mandatory = $true)]$ProbeObj,
        [Parameter(Mandatory = $true)][int]$DpiFlag
    )

    $recs = @(Confirm-StaSubCaseOk -ProbeObj $ProbeObj -Key 'click1Layout')
    if ($recs.Count -ne 3) { throw "Expected 3 Click1Form records (dpiFlag=$DpiFlag), got $($recs.Count)" }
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
    return "dpi=$DpiFlag(scale=$($recs[0].dpiScale))"
}
