#Requires -Version 5.1
<#
.SYNOPSIS
    Medium-IL Win32 Pre-Flight Gate, Click-1/Reminder WinForms UI, STA UAC Launcher,
    and Hardened Output-Only Named Pipe Server for elevated-exec.
.DESCRIPTION
    Unified single-assembly BrokerHelper.cs loader with atomic DATA_DIR\bin DLL cache
    (-BuildCache / -CacheDir), Win32 interactive pre-flight, runner protocol & SHA-256
    completeness verification, WinForms modals, STA ShellExecuteExW("runas"), and hardened
    output-only Named Pipe server.
#>
[CmdletBinding()]
param(
    [switch]$PreflightOnly,
    [switch]$BuildCache,
    [string]$RunnerPath = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1',
    [string]$CacheDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Diagnostics on stderr are UTF-8 regardless of the system OEM code page (the broker
# decodes helper stderr as UTF-8). Does not touch the console code page.
if ($MyInvocation.InvocationName -ne '.') {
    [Console]::SetError((New-Object System.IO.StreamWriter([Console]::OpenStandardError(), (New-Object System.Text.UTF8Encoding($false))) -Property @{ AutoFlush = $true }))
}

$script:HelperRoot = $PSScriptRoot
$script:HelperCacheDir = $CacheDir

$script:HelperReferencedAssemblies = @(
    'System.Windows.Forms',
    'System.Drawing',
    'System.Core',
    'System.Web.Extensions'
)

function Get-HelperBytesSha256Hex {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Read-BrokerHelperCSharpSource {
    param([string]$HelperDir = $script:HelperRoot)
    if ([string]::IsNullOrWhiteSpace($HelperDir)) { $HelperDir = $PSScriptRoot }
    $csPath = [System.IO.Path]::Combine($HelperDir, 'BrokerHelper.cs')
    if (-not [System.IO.File]::Exists($csPath)) {
        throw "BrokerHelper.cs not found at: $csPath"
    }
    $attrs = [System.IO.File]::GetAttributes($csPath)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "ReparsePoint detected on BrokerHelper.cs: $csPath"
    }
    $csBytes = [System.IO.File]::ReadAllBytes($csPath)
    $sha16 = (Get-HelperBytesSha256Hex $csBytes).Substring(0, 16)
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $offset = if ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF) { 3 } else { 0 }
    $csText = $strictUtf8.GetString($csBytes, $offset, $csBytes.Length - $offset)
    return [pscustomobject]@{
        Path  = $csPath
        Sha16 = $sha16
        Text  = $csText
    }
}

function Initialize-BrokerHelperTypes {
    [CmdletBinding()]
    param(
        [string]$CacheDir = $script:HelperCacheDir,
        [string]$HelperDir = $script:HelperRoot
    )

    if (('AgentElevation.PreflightNative' -as [type]) -and ('AgentElevation.BrokerEngine' -as [type])) {
        return
    }

    $src = Read-BrokerHelperCSharpSource -HelperDir $HelperDir

    if (-not [string]::IsNullOrWhiteSpace($CacheDir) -and [System.IO.Directory]::Exists($CacheDir)) {
        $dirAttrs = [System.IO.File]::GetAttributes($CacheDir)
        if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            $dllPath = [System.IO.Path]::Combine($CacheDir, "AgentElevation.Helper.$($src.Sha16).dll")
            if ([System.IO.File]::Exists($dllPath)) {
                $dllAttrs = [System.IO.File]::GetAttributes($dllPath)
                if (($dllAttrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                    try {
                        $dllBytes = [System.IO.File]::ReadAllBytes($dllPath)
                        $null = [System.Reflection.Assembly]::Load($dllBytes)
                        if (('AgentElevation.PreflightNative' -as [type]) -and ('AgentElevation.BrokerEngine' -as [type])) {
                            return
                        }
                    } catch {
                        # Fall back to in-process compilation below.
                    }
                }
            }
        }
    }

    Add-Type -TypeDefinition $src.Text -Language CSharp -ReferencedAssemblies $script:HelperReferencedAssemblies
}

function Build-BrokerHelperCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CacheDir,
        [string]$HelperDir = $script:HelperRoot
    )

    if ([string]::IsNullOrWhiteSpace($CacheDir)) {
        throw 'CacheDir must not be empty when -BuildCache is specified.'
    }

    [System.IO.Directory]::CreateDirectory($CacheDir) | Out-Null
    $dirAttrs = [System.IO.File]::GetAttributes($CacheDir)
    if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "ReparsePoint detected on CacheDir: $CacheDir"
    }

    $src = Read-BrokerHelperCSharpSource -HelperDir $HelperDir
    $dllName = "AgentElevation.Helper.$($src.Sha16).dll"
    $dllPath = [System.IO.Path]::Combine($CacheDir, $dllName)
    $cached = $false

    if ([System.IO.File]::Exists($dllPath)) {
        $dllAttrs = [System.IO.File]::GetAttributes($dllPath)
        if (($dllAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ReparsePoint detected on cached helper DLL: $dllPath"
        }
        $fi = New-Object System.IO.FileInfo($dllPath)
        if ($fi.Length -gt 0) {
            $cached = $true
        }
    }

    if (-not $cached) {
        $tmpDll = [System.IO.Path]::Combine($CacheDir, ("AgentElevation.Helper.$($src.Sha16).tmp." + $PID + '.' + [Guid]::NewGuid().ToString('N') + '.dll'))
        try {
            Add-Type -TypeDefinition $src.Text -Language CSharp -ReferencedAssemblies $script:HelperReferencedAssemblies -OutputAssembly $tmpDll
            try {
                [System.IO.File]::Move($tmpDll, $dllPath)
            } catch {
                if (-not [System.IO.File]::Exists($dllPath)) {
                    throw
                }
            }
        } finally {
            if ([System.IO.File]::Exists($tmpDll)) {
                Remove-Item -LiteralPath $tmpDll -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # Prune stale AgentElevation.Helper.<hex>.dll files (leave any in-flight .tmp. files alone)
    $di = New-Object System.IO.DirectoryInfo($CacheDir)
    foreach ($f in $di.GetFiles('AgentElevation.Helper.*.dll')) {
        if ($f.Name -match '^AgentElevation\.Helper\.[0-9a-fA-F]{16}\.dll$' -and
            $f.Name -ine $dllName -and
            ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            try { [System.IO.File]::Delete($f.FullName) } catch { }
        }
    }

    return [pscustomobject]@{
        ok      = $true
        cached  = $cached
        sha16   = $src.Sha16
        dllPath = $dllPath
    }
}

# Thin PowerShell wrappers over the C# pre-flight so tests can inject trusted SIDs / paths.
function Evaluate-PreflightState {
    [CmdletBinding()]
    param(
        [int]$SessionId,
        [AllowEmptyString()][string]$WinSta,
        [AllowEmptyString()][string]$ThreadDesktop,
        [bool]$ConnectOk,
        [int]$ConnectState,
        [bool]$InfoExOk,
        [int]$InfoExBytes,
        [int]$Level,
        [int]$SessionFlags,
        [bool]$InputDesktopOk,
        [AllowEmptyString()][string]$InputDesktopName,
        [int]$InputDesktopError
    )

    Initialize-BrokerHelperTypes
    $state = New-Object AgentElevation.PreflightWin32State
    foreach ($name in 'SessionId', 'WinSta', 'ThreadDesktop', 'ConnectOk', 'ConnectState', 'InfoExOk', 'InfoExBytes', 'Level', 'SessionFlags', 'InputDesktopOk', 'InputDesktopName', 'InputDesktopError') {
        $state.$name = Get-Variable -Name $name -ValueOnly
    }
    return [AgentElevation.PreflightNative]::EvaluateSession($state)
}

function Test-RunnerPathSecurity {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$RunnerPath,
        [string[]]$TrustedOwnerSids = $null,
        [string[]]$TrustedWriteSids = $null,
        [string[]]$ProgramFilesDirs = $null,
        [int]$ExpectedProtocol = -1
    )

    Initialize-BrokerHelperTypes
    if ($ExpectedProtocol -lt 0) { $ExpectedProtocol = [AgentElevation.PreflightNative]::ExpectedRunnerProtocol }
    return [AgentElevation.PreflightNative]::CheckRunner($RunnerPath, $TrustedOwnerSids, $TrustedWriteSids, $ProgramFilesDirs, $ExpectedProtocol)
}

# -PreflightResult / -UacExitCode inject C#-side constant stubs (test seams); production passes neither.
function New-BrokerEngine {
    [CmdletBinding()]
    param(
        [object]$PreflightResult,
        [Nullable[int]]$UacExitCode
    )

    Initialize-BrokerHelperTypes
    $pf = if ($null -ne $PreflightResult) { [AgentElevation.BrokerEngine]::ConstantPreflight($PreflightResult) } else { $null }
    $uac = if ($null -ne $UacExitCode) { [AgentElevation.BrokerEngine]::ConstantUacLauncher([int]$UacExitCode) } else { $null }
    return New-Object AgentElevation.BrokerEngine($pf, $uac)
}

function Invoke-BrokerHelperMain {
    [CmdletBinding()]
    param(
        [switch]$PreflightOnly,
        [switch]$BuildCache,
        [string]$RunnerPath,
        [string]$CacheDir = ''
    )

    $script:HelperCacheDir = $CacheDir

    if ($BuildCache) {
        $buildRes = Build-BrokerHelperCache -CacheDir $CacheDir
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($buildRes | ConvertTo-Json -Compress) + "`n")
        $stdout = [Console]::OpenStandardOutput()
        $stdout.Write($bytes, 0, $bytes.Length)
        $stdout.Flush()
        exit 0
    }

    if ($PreflightOnly) {
        try {
            Initialize-BrokerHelperTypes -CacheDir $CacheDir
            [AgentElevation.HelperIo]::WriteLine(([AgentElevation.PreflightNative]::Check($RunnerPath)).ToJson())
        } catch {
            # The C# types could not be loaded, so emit the contract JSON by hand.
            $fallback = [ordered]@{ ok = $false; code = 'E_RUNNER_INVALID'; exitCode = 1204; detail = "Preflight initialization failed: $($_.Exception.Message)" }
            $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($fallback | ConvertTo-Json -Compress) + "`n")
            $stdout = [Console]::OpenStandardOutput()
            $stdout.Write($bytes, 0, $bytes.Length)
            $stdout.Flush()
        }
        exit 0
    }

    # Interactive: the engine runs the pre-flight itself (C#), per-request runner path; the reminder only
    # needs the session check, so -RunnerPath is not used here.
    $engine = New-BrokerEngine
    $engine.StartStdinReaderThread($null)
    exit $engine.RunMainLoop()
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BrokerHelperMain -PreflightOnly:$PreflightOnly -BuildCache:$BuildCache -RunnerPath $RunnerPath -CacheDir $CacheDir
}
