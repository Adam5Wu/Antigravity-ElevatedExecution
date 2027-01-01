#Requires -Version 5.1
<#
.SYNOPSIS
    Shared deterministic C# helper source hashing, UTF-8 loading, and C# compilation
    for broker_helper.ps1 and Install-ElevationRunner.ps1.
#>

# SYNC-INVARIANT [SYNC-EE-HELPER-HASH]: Mirror of EE/sidecars/broker/helperProc.mjs:computeHelperSourceSha16. Keep both implementations in sync.
function Get-BrokerHelperSourceHash {
    param(
        [string]$HelperDir = '',
        [switch]$RequireUtf8Bom
    )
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
            if ($RequireUtf8Bom -and ($rawBytes.Length -lt 3 -or $rawBytes[0] -ne 0xEF -or $rawBytes[1] -ne 0xBB -or $rawBytes[2] -ne 0xBF)) {
                throw "Source artifact '$($fi.FullName)' must have a UTF-8 BOM (EF BB BF)."
            }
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
# END SYNC-INVARIANT [SYNC-EE-HELPER-HASH]

function Read-BrokerHelperCSharpSource {
    param(
        [string]$HelperDir = '',
        [pscustomobject]$SourceInfo = $null,
        [switch]$RequireUtf8Bom
    )
    if ($null -eq $SourceInfo) {
        $SourceInfo = Get-BrokerHelperSourceHash -HelperDir $HelperDir -RequireUtf8Bom:$RequireUtf8Bom
    }
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $sources = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $SourceInfo.Files) {
        $csBytes = [byte[]]$item.Bytes
        $hasBom = ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF)
        if ($RequireUtf8Bom -and -not $hasBom) {
            throw "Source artifact '$($item.Path)' must have a UTF-8 BOM (EF BB BF)."
        }
        $offset = if ($hasBom) { 3 } else { 0 }
        $sources.Add($strictUtf8.GetString($csBytes, $offset, $csBytes.Length - $offset)) | Out-Null
    }
    return [pscustomobject]@{
        HelperDir = $SourceInfo.HelperDir
        Sha16     = $SourceInfo.Sha16
        Files     = $SourceInfo.Files
        Sources   = $sources.ToArray()
    }
}

# SYNC-INVARIANT [SYNC-EE-RUNNER-COMPILE]: Mirror of EE/runner/Invoke-ElevatedRunner.ps1:Initialize-RunnerNativeTypes. Keep both implementations in sync.
function Invoke-CompileCSharpSources {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Sources,

        [Parameter(Mandatory = $false)]
        [string]$OutputAssembly = '',

        [Parameter(Mandatory = $false)]
        [string[]]$ReferencedAssemblies = @('System.dll', 'System.Core.dll'),

        [Parameter(Mandatory = $false)]
        [switch]$GenerateExecutable,

        [Parameter(Mandatory = $false)]
        [string]$MainClass = '',

        [Parameter(Mandatory = $false)]
        [string]$ErrorContext = 'C# compilation'
    )

    if ($null -eq $Sources -or $Sources.Count -eq 0) {
        throw "$ErrorContext sources must not be empty."
    }

    $cp = New-Object System.CodeDom.Compiler.CompilerParameters
    $cp.TreatWarningsAsErrors = $false
    foreach ($refAsm in @($ReferencedAssemblies)) {
        if (-not [string]::IsNullOrWhiteSpace($refAsm)) {
            [void]$cp.ReferencedAssemblies.Add($refAsm)
        }
    }

    if ([string]::IsNullOrWhiteSpace($OutputAssembly)) {
        if ($GenerateExecutable) {
            throw 'OutputAssembly is required when -GenerateExecutable is specified.'
        }
        $cp.GenerateInMemory = $true
    } else {
        $cp.GenerateInMemory = $false
        $cp.OutputAssembly = $OutputAssembly
        if ($GenerateExecutable) {
            $cp.GenerateExecutable = $true
            if (-not [string]::IsNullOrWhiteSpace($MainClass)) {
                $cp.MainClass = $MainClass
            }
        }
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
            throw "$ErrorContext failed:`n$msg"
        }
        if ([string]::IsNullOrWhiteSpace($OutputAssembly)) {
            return $cr.CompiledAssembly
        }
        return $cr.PathToAssembly
    } finally {
        $provider.Dispose()
    }
}
# END SYNC-INVARIANT [SYNC-EE-RUNNER-COMPILE]
