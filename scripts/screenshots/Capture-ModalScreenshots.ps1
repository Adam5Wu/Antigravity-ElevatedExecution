#Requires -Version 5.1
<#
.SYNOPSIS
    Captures or verifies Dark and Light WinForms Click-1 modal screenshots for Elevated Execution.
.DESCRIPTION
    In -Check mode, constructs Dark and Light Click-1 forms offscreen without calling Show(),
    forces control handle creation, validates layout/bounds/theme/proceed-button state, and renders
    offscreen bitmaps in memory with zero desktop flash and zero disk writes.
    In interactive mode (when -Check is omitted), disables TopMost and ShowInTaskbar, shows each
    form unobtrusively, captures via PrintWindow(PW_RENDERFULLCONTENT=2) with DrawToBitmap fallback,
    and writes modal-dark.png / modal-light.png.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$Check,
    [ValidateSet('Dark', 'Light', 'Both')]
    [string]$Theme = 'Both',
    [string]$OutDir = '',
    [string]$CacheDir = $env:AE_TEST_CACHE_DIR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $psExe = Join-Path $PSHOME 'powershell.exe'
    $relaunchArgs = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Theme', $Theme)
    if ($Check) {
        $relaunchArgs += '-Check'
    }
    if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
        $relaunchArgs += @('-OutDir', $OutDir)
    }
    if (-not [string]::IsNullOrWhiteSpace($CacheDir)) {
        $relaunchArgs += @('-CacheDir', $CacheDir)
    }
    & $psExe @relaunchArgs
    exit $LASTEXITCODE
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$helperScript = Join-Path $repoRoot 'sidecars\broker\broker_helper.ps1'
if (-not [System.IO.File]::Exists($helperScript)) {
    throw "Required broker helper script not found: $helperScript"
}
. $helperScript
Initialize-BrokerHelperTypes -CacheDir $CacheDir
[AgentElevation.BrokerEngine]::EnsureDpiAwareness()

if (-not $Check -and -not ('AeModalCaptureNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AeModalCaptureNative
{
    public const uint PW_RENDERFULLCONTENT = 2;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);
}
'@
}

function Get-ModalMockRequest {
    param([Parameter(Mandatory = $true)][string]$MockJsonPath)

    $raw = Get-Content -LiteralPath $MockJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $req = New-Object AgentElevation.BrokerRequestData
    $req.RequestId = [string]$raw.RequestId
    $req.Mode = [string]$raw.Mode
    $req.CallerPlugin = [string]$raw.CallerPlugin
    $req.Reason = [string]$raw.Reason
    $req.WorkDir = [string]$raw.WorkDir
    $req.Args = [string[]]@($raw.Args)
    $req.HasTargetMeta = [bool]$raw.HasTargetMeta
    $req.TargetPath = [string]$raw.TargetPath
    $req.TargetSubsystem = [string]$raw.TargetSubsystem
    $req.TargetPublisher = [string]$raw.TargetPublisher
    $req.ManifestSha256 = [string]$raw.ManifestSha256
    $req.Click1TimeoutSeconds = [int]$raw.Click1TimeoutSeconds
    $req.ScriptTruncated = [bool]$raw.ScriptTruncated
    $req.ScriptPreview = [string]$raw.ScriptPreview
    $req.IsSubagent = [bool]$raw.IsSubagent
    $req.AttributionAgentLabel = [string]$raw.AttributionAgentLabel
    $req.AttributionRole = [string]$raw.AttributionRole
    $req.Workspace = [string]$raw.Workspace
    $req.ConversationId = [string]$raw.ConversationId
    $req.StepIndex = [string]$raw.StepIndex
    $req.ToolCallId = [string]$raw.ToolCallId
    return $req
}

function Get-AllChildControls {
    param([Parameter(Mandatory = $true)][System.Windows.Forms.Control]$Root)

    $list = New-Object 'System.Collections.Generic.List[System.Windows.Forms.Control]'
    foreach ($child in $Root.Controls) {
        $list.Add($child)
        foreach ($sub in (Get-AllChildControls -Root $child)) {
            $list.Add($sub)
        }
    }
    return $list
}

function Get-ControlClientBounds {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory = $true)][System.Windows.Forms.Control]$Control
    )

    $screenRect = $Control.Parent.RectangleToScreen($Control.Bounds)
    return $Form.RectangleToClient($screenRect)
}

function Test-BitmapHasVariance {
    param([Parameter(Mandatory = $true)][System.Drawing.Bitmap]$Bitmap)

    if ($Bitmap.Width -le 4 -or $Bitmap.Height -le 4) {
        return $false
    }
    $first = $Bitmap.GetPixel(2, 2).ToArgb()
    $stepX = [Math]::Max(1, [int]($Bitmap.Width / 24))
    $stepY = [Math]::Max(1, [int]($Bitmap.Height / 24))
    for ($y = 2; $y -lt ($Bitmap.Height - 2); $y += $stepY) {
        for ($x = 2; $x -lt ($Bitmap.Width - 2); $x += $stepX) {
            if ($Bitmap.GetPixel($x, $y).ToArgb() -ne $first) {
                return $true
            }
        }
    }
    return $false
}

function Test-PngMemoryEncoding {
    param([Parameter(Mandatory = $true)][System.Drawing.Bitmap]$Bitmap)

    $ms = New-Object System.IO.MemoryStream
    try {
        $Bitmap.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $bytes = $ms.ToArray()
        if ($bytes.Length -lt 24) {
            throw "Encoded PNG buffer too small ($($bytes.Length) bytes)."
        }
        $sig = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        for ($i = 0; $i -lt 8; $i++) {
            if ($bytes[$i] -ne $sig[$i]) {
                throw 'Encoded PNG buffer has invalid PNG signature.'
            }
        }
        return $bytes.Length
    } finally {
        $ms.Dispose()
    }
}

function Test-Click1ModalLayout {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory = $true)][AgentElevation.DialogTheme]$DialogTheme,
        [Parameter(Mandatory = $true)][System.Windows.Forms.Button]$ProceedButton,
        [Parameter(Mandatory = $true)][string]$ThemeLabel
    )

    if (-not $Form.IsHandleCreated) {
        throw "$ThemeLabel modal form handle was not created."
    }
    if ($Form.ClientSize.Width -le 0 -or $Form.ClientSize.Height -le 0) {
        throw "$ThemeLabel modal has invalid ClientSize ($($Form.ClientSize.Width)x$($Form.ClientSize.Height))."
    }
    if (-not $ProceedButton.Enabled) {
        throw "$ThemeLabel _proceedButton.Enabled was not enabled for capture."
    }
    if ($DialogTheme.IsDark) {
        $hex = ('#{0:X2}{1:X2}{2:X2}' -f $Form.BackColor.R, $Form.BackColor.G, $Form.BackColor.B)
        if ($hex -ne '#202020') {
            throw "$ThemeLabel expected dark BackColor #202020, got $hex."
        }
    } else {
        if ($Form.BackColor.ToArgb() -ne [System.Drawing.SystemColors]::Control.ToArgb()) {
            throw "$ThemeLabel expected light SystemColors.Control BackColor."
        }
    }

    $allControls = Get-AllChildControls -Root $Form
    $byName = @{}
    foreach ($ctrl in $allControls) {
        $null = $ctrl.Handle
        if (-not $ctrl.IsHandleCreated) {
            throw "$ThemeLabel child control '$($ctrl.Name)' handle was not created."
        }
        if (-not [string]::IsNullOrEmpty($ctrl.Name) -and -not $byName.ContainsKey($ctrl.Name)) {
            $byName[$ctrl.Name] = $ctrl
        }
    }

    foreach ($reqName in @('topScrollHost', 'lblPreviewHdr', 'previewWrapper', 'txtPreview', 'statusPanel', 'btnPanel')) {
        if (-not $byName.ContainsKey($reqName)) {
            throw "$ThemeLabel missing expected control '$reqName'."
        }
    }

    $rTop = Get-ControlClientBounds -Form $Form -Control $byName['topScrollHost']
    $rHdr = Get-ControlClientBounds -Form $Form -Control $byName['lblPreviewHdr']
    $rPrev = Get-ControlClientBounds -Form $Form -Control $byName['previewWrapper']
    $rStat = Get-ControlClientBounds -Form $Form -Control $byName['statusPanel']
    $rBtns = Get-ControlClientBounds -Form $Form -Control $byName['btnPanel']

    if ($rTop.Bottom -gt $rHdr.Top) {
        throw "$ThemeLabel overlap: topScrollHost.Bottom ($($rTop.Bottom)) > lblPreviewHdr.Top ($($rHdr.Top))."
    }
    if ($rHdr.Bottom -gt $rPrev.Top) {
        throw "$ThemeLabel overlap: lblPreviewHdr.Bottom ($($rHdr.Bottom)) > previewWrapper.Top ($($rPrev.Top))."
    }
    if ($rPrev.Bottom -gt $rStat.Top) {
        throw "$ThemeLabel overlap: previewWrapper.Bottom ($($rPrev.Bottom)) > statusPanel.Top ($($rStat.Top))."
    }
    if ($rStat.Bottom -gt $rBtns.Top) {
        throw "$ThemeLabel overlap: statusPanel.Bottom ($($rStat.Bottom)) > btnPanel.Top ($($rBtns.Top))."
    }
    if ($rBtns.Bottom -gt $Form.ClientSize.Height) {
        throw "$ThemeLabel clip: btnPanel.Bottom ($($rBtns.Bottom)) > ClientSize.Height ($($Form.ClientSize.Height))."
    }
}

function New-CroppedDwmBitmap {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory = $true)][System.Drawing.Bitmap]$SourceBitmap
    )

    $winRect = New-Object AeModalCaptureNative+RECT
    $extRect = New-Object AeModalCaptureNative+RECT
    $gotWin = [AeModalCaptureNative]::GetWindowRect($Form.Handle, [ref]$winRect)
    $hrExt = [AeModalCaptureNative]::DwmGetWindowAttribute($Form.Handle, 9, [ref]$extRect, [System.Runtime.InteropServices.Marshal]::SizeOf($extRect))
    if (-not $gotWin -or $hrExt -ne 0) {
        return $null
    }
    $cropX = [Math]::Max(0, $extRect.Left - $winRect.Left)
    $cropY = [Math]::Max(0, $extRect.Top - $winRect.Top)
    $cropW = [Math]::Min($SourceBitmap.Width - $cropX, $extRect.Right - $extRect.Left)
    $cropH = [Math]::Min($SourceBitmap.Height - $cropY, $extRect.Bottom - $extRect.Top)
    if ($cropW -le 0 -or $cropH -le 0 -or ($cropX -eq 0 -and $cropY -eq 0 -and $cropW -eq $SourceBitmap.Width -and $cropH -eq $SourceBitmap.Height)) {
        return $null
    }

    $cropped = New-Object System.Drawing.Bitmap($cropW, $cropH, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($cropped)
    try {
        $srcRect = New-Object System.Drawing.Rectangle($cropX, $cropY, $cropW, $cropH)
        $dstRect = New-Object System.Drawing.Rectangle(0, 0, $cropW, $cropH)
        $g.DrawImage($SourceBitmap, $dstRect, $srcRect, [System.Drawing.GraphicsUnit]::Pixel)
    } finally {
        $g.Dispose()
    }
    return $cropped
}

$mockPath = Join-Path $PSScriptRoot 'mock-modal.json'
$req = Get-ModalMockRequest -MockJsonPath $mockPath
$resolvedOutDir = if ([string]::IsNullOrWhiteSpace($OutDir)) { Join-Path $repoRoot 'assets' } else { [System.IO.Path]::GetFullPath($OutDir) }
$dpiScale = [double][AgentElevation.BrokerEngine]::GetSystemDpiScale()
$proceedField = [AgentElevation.BrokerEngine].GetField('_proceedButton', [System.Reflection.BindingFlags]'NonPublic,Instance')
if ($null -eq $proceedField) {
    throw 'BrokerEngine missing _proceedButton field.'
}

$themesToRun = switch ($Theme) {
    'Dark'  { @('Dark') }
    'Light' { @('Light') }
    default { @('Dark', 'Light') }
}

$summaries = New-Object 'System.Collections.Generic.List[string]'

foreach ($themeName in $themesToRun) {
    $themeMode = if ($themeName -eq 'Dark') { [AgentElevation.DialogThemeMode]::Dark } else { [AgentElevation.DialogThemeMode]::Light }
    $dialogTheme = [AgentElevation.DialogTheme]::Create($themeMode)
    $engine = New-Object AgentElevation.BrokerEngine($null, $null)
    $form = $engine.BuildClick1Form($req, $dialogTheme)
    try {
        $proceedBtn = $proceedField.GetValue($engine)
        if ($null -eq $proceedBtn) {
            throw "$themeName modal failed to expose _proceedButton."
        }
        $proceedBtn.Enabled = $true

        if ($Check) {
            $form.CreateControl()
            $null = $form.Handle
            $form.PerformLayout()

            Test-Click1ModalLayout -Form $form -DialogTheme $dialogTheme -ProceedButton $proceedBtn -ThemeLabel $themeName

            $bmp = New-Object System.Drawing.Bitmap($form.Width, $form.Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
            try {
                $form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
                if (-not (Test-BitmapHasVariance -Bitmap $bmp)) {
                    throw "$themeName offscreen DrawToBitmap produced a uniform/blank image."
                }
                $pngBytes = Test-PngMemoryEncoding -Bitmap $bmp
                $summaries.Add("$($themeName.ToLowerInvariant())=$($bmp.Width)x$($bmp.Height)/${pngBytes}B(offscreen)")
            } finally {
                $bmp.Dispose()
            }
        } else {
            $form.TopMost = $false
            $form.ShowInTaskbar = $false
            $form.Show()
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 120
            [System.Windows.Forms.Application]::DoEvents()

            Test-Click1ModalLayout -Form $form -DialogTheme $dialogTheme -ProceedButton $proceedBtn -ThemeLabel $themeName

            $captureMethod = 'PrintWindow'
            $rawBmp = New-Object System.Drawing.Bitmap($form.Width, $form.Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
            $finalBmp = $null
            try {
                $g = [System.Drawing.Graphics]::FromImage($rawBmp)
                try {
                    $hdc = $g.GetHdc()
                    try {
                        $pwOk = [AeModalCaptureNative]::PrintWindow($form.Handle, $hdc, [AeModalCaptureNative]::PW_RENDERFULLCONTENT)
                    } finally {
                        $g.ReleaseHdc($hdc)
                    }
                } finally {
                    $g.Dispose()
                }

                if (-not $pwOk -or -not (Test-BitmapHasVariance -Bitmap $rawBmp)) {
                    $captureMethod = 'DrawToBitmap-fallback'
                    $form.DrawToBitmap($rawBmp, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
                    if (-not (Test-BitmapHasVariance -Bitmap $rawBmp)) {
                        throw "$themeName interactive capture produced a blank image."
                    }
                    $finalBmp = $rawBmp
                } else {
                    $cropped = New-CroppedDwmBitmap -Form $form -SourceBitmap $rawBmp
                    if ($null -ne $cropped) {
                        $finalBmp = $cropped
                    } else {
                        $finalBmp = $rawBmp
                    }
                }

                if (-not (Test-Path -LiteralPath $resolvedOutDir -PathType Container)) {
                    New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null
                }
                $outFile = Join-Path $resolvedOutDir ("modal-{0}.png" -f $themeName.ToLowerInvariant())
                $finalBmp.Save($outFile, [System.Drawing.Imaging.ImageFormat]::Png)
                $fileLen = (Get-Item -LiteralPath $outFile).Length
                $summaries.Add("$($themeName.ToLowerInvariant())=$($finalBmp.Width)x$($finalBmp.Height)/${fileLen}B($captureMethod)")
            } finally {
                if ($null -ne $finalBmp -and -not [object]::ReferenceEquals($finalBmp, $rawBmp)) {
                    $finalBmp.Dispose()
                }
                $rawBmp.Dispose()
                $form.Close()
            }
        }
    } finally {
        $form.Dispose()
        $engine.Dispose()
    }
}

$modeTag = if ($Check) { 'CHECK' } else { 'CAPTURED' }
Write-Output ("[$modeTag] EE modal (dpiScale={0:0.##}; {1})" -f $dpiScale, ($summaries -join ', '))
