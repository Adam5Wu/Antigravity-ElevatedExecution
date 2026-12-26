#Requires -Version 5.1
<#
.SYNOPSIS
    Medium-IL Win32 Pre-Flight Gate, Click-1/Reminder WinForms UI, STA UAC Launcher,
    and Hardened Output-Only Named Pipe Server for elevated-exec.
.DESCRIPTION
    PowerShell fallback loader and test wrapper for sidecars\broker\helper\*.cs when
    Program Files AgentElevation.Helper.<sha16>.exe is unavailable or -BuildCache /
    -CacheDir DLL caching is requested. Compiles helper\*.cs into a single assembly
    cached in DATA_DIR\bin\AgentElevation.Helper.<sha16>.dll and exposes Win32
    interactive pre-flight, runner protocol & SHA-256 completeness verification,
    WinForms modals, STA ShellExecuteExW("runas"), and hardened output-only Named
    Pipe server.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Diagnostics on stderr are UTF-8 regardless of the system OEM code page (the broker
# decodes helper stderr as UTF-8). Does not touch the console code page.
if ($MyInvocation.InvocationName -ne '.') {
    [Console]::SetError((New-Object System.IO.StreamWriter([Console]::OpenStandardError(), (New-Object System.Text.UTF8Encoding($false))) -Property @{ AutoFlush = $true }))
}

$script:HelperRoot = $PSScriptRoot
$script:HelperSourceDir = [System.IO.Path]::Combine($PSScriptRoot, 'helper')
$script:HelperCacheDir = ''

$script:HelperReferencedAssemblies = @(
    'System.dll',
    'System.Core.dll',
    'System.Drawing.dll',
    'System.Windows.Forms.dll',
    'System.Web.Extensions.dll'
)

function Get-HelperBytesSha256Hex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) {
        throw 'Bytes must not be null.'
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Write-Utf8StdoutLine {
    param([string]$Line)
    if ($null -eq $Line) { $Line = '' }
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Line + "`n")
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($bytes, 0, $bytes.Length)
    $stdout.Flush()
}

function Get-BrokerHelperSourceHash {
    param([string]$HelperDir = $script:HelperSourceDir)
    if ([string]::IsNullOrWhiteSpace($HelperDir)) {
        $HelperDir = [System.IO.Path]::Combine($PSScriptRoot, 'helper')
    }
    if (-not [System.IO.Directory]::Exists($HelperDir)) {
        throw "Helper source directory not found at: $HelperDir"
    }
    $dirAttrs = [System.IO.File]::GetAttributes($HelperDir)
    if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "ReparsePoint detected on helper source directory: $HelperDir"
    }

    $di = New-Object System.IO.DirectoryInfo($HelperDir)
    $csFiles = @($di.GetFiles('*.cs') | Where-Object { $_.Extension -ieq '.cs' })
    if ($csFiles.Count -eq 0) {
        throw "No .cs source files found in helper directory: $HelperDir"
    }

    $entries = New-Object 'System.Collections.Generic.Dictionary[string, System.IO.FileInfo]' ([System.StringComparer]::Ordinal)
    $lowerNames = New-Object string[] $csFiles.Count
    for ($i = 0; $i -lt $csFiles.Count; $i++) {
        $fi = $csFiles[$i]
        if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ReparsePoint detected on helper source file: $($fi.FullName)"
        }
        $lower = $fi.Name.ToLowerInvariant()
        if ($entries.ContainsKey($lower)) {
            throw "Duplicate case-insensitive helper source filename: $($fi.Name)"
        }
        $lowerNames[$i] = $lower
        $entries[$lower] = $fi
    }
    [Array]::Sort($lowerNames, [System.StringComparer]::Ordinal)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fileItems = New-Object 'System.Collections.Generic.List[pscustomobject]'
    try {
        foreach ($lower in $lowerNames) {
            $fi = $entries[$lower]
            $rawBytes = [System.IO.File]::ReadAllBytes($fi.FullName)
            $headerBytes = $utf8NoBom.GetBytes("$lower`n$($rawBytes.Length)`n")
            [void]$sha.TransformBlock($headerBytes, 0, $headerBytes.Length, $null, 0)
            if ($rawBytes.Length -gt 0) {
                [void]$sha.TransformBlock($rawBytes, 0, $rawBytes.Length, $null, 0)
            }
            $fileItems.Add([pscustomobject]@{
                Name      = $fi.Name
                LowerName = $lower
                Path      = $fi.FullName
                Bytes     = $rawBytes
            }) | Out-Null
        }
        $empty = New-Object byte[] 0
        [void]$sha.TransformFinalBlock($empty, 0, 0)
        $sha256Hex = ([System.BitConverter]::ToString($sha.Hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }

    return [pscustomobject]@{
        HelperDir = $HelperDir
        Sha16     = $sha256Hex.Substring(0, 16)
        Files     = $fileItems.ToArray()
    }
}

function Read-BrokerHelperCSharpSource {
    param(
        [string]$HelperDir = $script:HelperSourceDir,
        [pscustomobject]$SourceInfo = $null
    )
    if ($null -eq $SourceInfo) {
        $SourceInfo = Get-BrokerHelperSourceHash -HelperDir $HelperDir
    }
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $sources = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $SourceInfo.Files) {
        $csBytes = [byte[]]$item.Bytes
        $offset = if ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF) { 3 } else { 0 }
        $sources.Add($strictUtf8.GetString($csBytes, $offset, $csBytes.Length - $offset)) | Out-Null
    }
    return [pscustomobject]@{
        HelperDir = $SourceInfo.HelperDir
        Sha16     = $SourceInfo.Sha16
        Files     = $SourceInfo.Files
        Sources   = $sources.ToArray()
    }
}

function Invoke-CompileBrokerHelperAssembly {
    param(
        [string[]]$Sources,
        [string]$OutputAssembly = ''
    )
    if ($null -eq $Sources -or $Sources.Count -eq 0) {
        throw 'Helper C# sources must not be empty.'
    }
    $cp = New-Object System.CodeDom.Compiler.CompilerParameters
    $cp.TreatWarningsAsErrors = $false
    foreach ($refAsm in $script:HelperReferencedAssemblies) {
        [void]$cp.ReferencedAssemblies.Add($refAsm)
    }
    if ([string]::IsNullOrWhiteSpace($OutputAssembly)) {
        $cp.GenerateInMemory = $true
    } else {
        $cp.GenerateInMemory = $false
        $cp.OutputAssembly = $OutputAssembly
    }

    $provider = New-Object Microsoft.CSharp.CSharpCodeProvider
    try {
        $cr = $provider.CompileAssemblyFromSource($cp, $Sources)
        $errs = @($cr.Errors | Where-Object { -not $_.IsWarning })
        if ($cr.Errors.HasErrors -or $errs.Count -gt 0) {
            $msg = ($errs | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
            if ([string]::IsNullOrWhiteSpace($msg)) {
                $msg = 'Unknown C# compilation error.'
            }
            throw "Helper C# compilation failed:`n$msg"
        }
        if ([string]::IsNullOrWhiteSpace($OutputAssembly)) {
            return $cr.CompiledAssembly
        }
        return $cr.PathToAssembly
    } finally {
        $provider.Dispose()
    }
}

function Test-BrokerHelperAssemblyFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not [System.IO.File]::Exists($Path)) {
        return $false
    }
    try {
        $attrs = [System.IO.File]::GetAttributes($Path)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        $asm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($Path))
        return ($null -ne $asm.GetType('AgentElevation.PreflightNative', $false) -and
                $null -ne $asm.GetType('AgentElevation.BrokerEngine', $false))
    } catch {
        return $false
    }
}

function Initialize-BrokerHelperTypes {
    [CmdletBinding()]
    param(
        [string]$CacheDir = $script:HelperCacheDir,
        [string]$HelperDir = $script:HelperSourceDir
    )

    if (('AgentElevation.PreflightNative' -as [type]) -and ('AgentElevation.BrokerEngine' -as [type])) {
        return
    }

    $srcHash = Get-BrokerHelperSourceHash -HelperDir $HelperDir

    if (-not [string]::IsNullOrWhiteSpace($CacheDir) -and [System.IO.Directory]::Exists($CacheDir)) {
        $dirAttrs = [System.IO.File]::GetAttributes($CacheDir)
        if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            $dllPath = [System.IO.Path]::Combine($CacheDir, "AgentElevation.Helper.$($srcHash.Sha16).dll")
            if (Test-BrokerHelperAssemblyFile -Path $dllPath) {
                return
            }
        }
    }

    $src = Read-BrokerHelperCSharpSource -HelperDir $HelperDir -SourceInfo $srcHash
    $null = Invoke-CompileBrokerHelperAssembly -Sources $src.Sources
}

function Build-BrokerHelperCache {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '', Justification = 'Legacy helper name preserved for callers and tests')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CacheDir,
        [string]$HelperDir = $script:HelperSourceDir
    )

    if ([string]::IsNullOrWhiteSpace($CacheDir)) {
        throw 'CacheDir must not be empty when -BuildCache is specified.'
    }

    [System.IO.Directory]::CreateDirectory($CacheDir) | Out-Null
    $dirAttrs = [System.IO.File]::GetAttributes($CacheDir)
    if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "ReparsePoint detected on CacheDir: $CacheDir"
    }

    $srcHash = Get-BrokerHelperSourceHash -HelperDir $HelperDir
    $dllName = "AgentElevation.Helper.$($srcHash.Sha16).dll"
    $dllPath = [System.IO.Path]::Combine($CacheDir, $dllName)
    $cached = $false

    if ([System.IO.File]::Exists($dllPath)) {
        $dllAttrs = [System.IO.File]::GetAttributes($dllPath)
        if (($dllAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ReparsePoint detected on cached helper DLL: $dllPath"
        }
        $cached = Test-BrokerHelperAssemblyFile -Path $dllPath
    }

    if (-not $cached) {
        $src = Read-BrokerHelperCSharpSource -HelperDir $HelperDir -SourceInfo $srcHash
        $tmpDll = [System.IO.Path]::Combine($CacheDir, ("AgentElevation.Helper.$($srcHash.Sha16).tmp." + $PID + '.' + [Guid]::NewGuid().ToString('N') + '.dll'))
        try {
            $null = Invoke-CompileBrokerHelperAssembly -Sources $src.Sources -OutputAssembly $tmpDll
            try {
                Move-Item -LiteralPath $tmpDll -Destination $dllPath -Force
            } catch {
                if (-not (Test-BrokerHelperAssemblyFile -Path $dllPath)) {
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
        sha16   = $srcHash.Sha16
        dllPath = $dllPath
    }
}

# Thin PowerShell wrappers over the C# pre-flight so tests can inject trusted SIDs / paths.
function Evaluate-PreflightState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '', Justification = 'Legacy helper name preserved for callers and tests')]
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
        [string]$RunnerPath = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1',
        [string]$CacheDir = ''
    )

    $script:HelperCacheDir = $CacheDir

    if ($BuildCache) {
        $buildRes = Build-BrokerHelperCache -CacheDir $CacheDir
        Write-Utf8StdoutLine ($buildRes | ConvertTo-Json -Compress)
        exit 0
    }

    if ($PreflightOnly) {
        try {
            Initialize-BrokerHelperTypes -CacheDir $CacheDir
            [AgentElevation.HelperIo]::WriteLine(([AgentElevation.PreflightNative]::Check($RunnerPath)).ToJson())
        } catch {
            # The C# types could not be loaded, so emit the contract JSON by hand.
            $fallback = [ordered]@{ ok = $false; code = 'E_RUNNER_INVALID'; exitCode = 1204; detail = "Preflight initialization failed: $($_.Exception.Message)" }
            Write-Utf8StdoutLine ($fallback | ConvertTo-Json -Compress)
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
    Invoke-BrokerHelperMain @args
}
