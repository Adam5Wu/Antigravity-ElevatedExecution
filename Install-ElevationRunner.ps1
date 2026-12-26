#Requires -Version 5.1
<#
.SYNOPSIS
    Elevated host bootstrap for the Antigravity elevation runner and helper executable.
.DESCRIPTION
    Creates and hardens C:\Program Files\AgentElevation\ and
    C:\ProgramData\AgentElevation\tmp\ with raw-SID ACLs and disabled inheritance,
    deploys and unblocks runner\Invoke-ElevatedRunner.ps1 and runner\RunnerNative.cs,
    precompiles AgentElevation.Runner.<sha16>.dll and runner.json, compiles
    sidecars\broker\helper\*.cs into AgentElevation.Helper.<sha16>.exe, optionally
    reaps an orphaned consent.exe PID when -StaleConsentPid is specified, and
    performs raw-SID self-verification.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, [int]::MaxValue)]
    [int]$StaleConsentPid = 0
)

Set-StrictMode -Version Latest

$script:ProgramFilesDir   = 'C:\Program Files\AgentElevation'
$script:RunnerDestPath    = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1'
$script:ProgramDataDir    = 'C:\ProgramData\AgentElevation'
$script:ProgramDataTmpDir = 'C:\ProgramData\AgentElevation\tmp'
$script:StaleConsentPid   = $StaleConsentPid

$script:SidSystem       = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$script:SidAdmins       = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$script:SidUsers        = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')

function Test-IsAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-RunnerSourceFile {
    # Format validation only (BOM, strict UTF-8, PS 5.1 syntax). Reparse-point/ancestry checks reuse the runner's
    # Test-PathSegmentChainNoReparsePoint, which is only available after this function has vetted the runner source.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )

    if (-not [System.IO.File]::Exists($SourcePath)) {
        throw "Source runner artifact not found: '$SourcePath'."
    }

    $bytes = [System.IO.File]::ReadAllBytes($SourcePath)
    if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
        throw "Source artifact '$SourcePath' must have a UTF-8 BOM (EF BB BF)."
    }

    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $null = $strictUtf8.GetString($bytes, 3, $bytes.Length - 3)

    if ([System.IO.Path]::GetExtension($SourcePath) -ieq '.ps1') {
        $tokens = $null
        $parseErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($SourcePath, [ref]$tokens, [ref]$parseErrors)
        if (@($parseErrors).Count -gt 0) {
            $first = $parseErrors[0]
            throw "Source runner '$SourcePath' failed PS 5.1 syntax parse at line $($first.Extent.StartLineNumber): $($first.Message)"
        }
    }

    return $true
}

# Reuse the runner's own path-chain / ACL validators (Test-PathSegmentChainNoReparsePoint, Test-RunnerTmpDirectory,
# $script:RunnerProtocolVersion) so the installer verifies exactly what the runner will enforce at run time.
# The source runner is vetted first; its dot-source guard makes this definitions-only.
Test-RunnerSourceFile -SourcePath (Join-Path $PSScriptRoot 'runner\Invoke-ElevatedRunner.ps1') | Out-Null
. (Join-Path $PSScriptRoot 'runner\Invoke-ElevatedRunner.ps1')

function New-HardenedDirectorySecurity {
    [CmdletBinding()]
    [OutputType([System.Security.AccessControl.DirectorySecurity])]
    param(
        [bool]$IncludeUsersReadExecute = $false,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins,
        [System.Security.Principal.SecurityIdentifier[]]$ExtraWriteSids = @()
    )

    $ds = New-Object System.Security.AccessControl.DirectorySecurity
    $ds.SetOwner($OwnerSid)
    $ds.SetAccessRuleProtection($true, $false)

    $grants = @(@($script:SidSystem, 'FullControl'), @($script:SidAdmins, 'FullControl'))
    foreach ($es in $ExtraWriteSids) {
        if ($null -ne $es -and $es.Value -ne $script:SidSystem.Value -and $es.Value -ne $script:SidAdmins.Value) {
            $grants += , @($es, 'FullControl')
        }
    }
    if ($IncludeUsersReadExecute) {
        $grants += , @($script:SidUsers, 'ReadAndExecute')
    }
    foreach ($g in $grants) {
        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $g[0], $g[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }

    return $ds
}

function Install-HardenedDirectory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [bool]$IncludeUsersReadExecute = $false,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins,
        [System.Security.Principal.SecurityIdentifier[]]$ExtraWriteSids = @()
    )

    # Also rejects an existing regular file at $Path (leaf must be a directory when it exists).
    Test-PathSegmentChainNoReparsePoint -Path $Path -RequireLeafDirectory -AllowMissing -CheckChildren

    $desc = if ($IncludeUsersReadExecute) {
        'Create/harden directory (Owner=Administrators, inheritance disabled, SYSTEM:F, Administrators:F, Users:RX)'
    } else {
        'Create/harden admin-only directory (Owner=Administrators, inheritance disabled, SYSTEM:F, Administrators:F ONLY)'
    }

    if ($PSCmdlet.ShouldProcess($Path, $desc)) {
        $ds = New-HardenedDirectorySecurity -IncludeUsersReadExecute:$IncludeUsersReadExecute -OwnerSid $OwnerSid -ExtraWriteSids $ExtraWriteSids
        if ([System.IO.Directory]::Exists($Path)) {
            [System.IO.Directory]::SetAccessControl($Path, $ds)
        } else {
            [System.IO.Directory]::CreateDirectory($Path, $ds) | Out-Null
            # Re-check after creation: a racing reparse point must not survive.
            Test-PathSegmentChainNoReparsePoint -Path $Path -RequireLeafDirectory -CheckChildren
        }
    }
}

function Get-BytesSha256Hex {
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
function Set-HardenedInheritedFileAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins
    )
    $fs = [System.IO.File]::GetAccessControl(
        $Path,
        [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
    )
    $fs.SetOwner($OwnerSid)
    $fs.SetAccessRuleProtection($false, $false)
    $existingRules = @($fs.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
    foreach ($r in $existingRules) {
        [void]$fs.RemoveAccessRuleSpecific($r)
    }
    [System.IO.File]::SetAccessControl($Path, $fs)
}

function Deploy-RunnerArtifact {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '', Justification = 'Legacy installer function name preserved')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestPath,

        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins
    )

    Test-RunnerSourceFile -SourcePath $SourcePath | Out-Null
    Test-PathSegmentChainNoReparsePoint -Path $SourcePath
    Test-PathSegmentChainNoReparsePoint -Path $DestPath -AllowMissing

    if ($PSCmdlet.ShouldProcess($DestPath, "Deploy, unblock, and harden runner artifact from '$SourcePath'")) {
        Copy-Item -LiteralPath $SourcePath -Destination $DestPath -Force
        Test-PathSegmentChainNoReparsePoint -Path $DestPath
        Unblock-File -LiteralPath $DestPath
        Set-HardenedInheritedFileAcl -Path $DestPath -OwnerSid $OwnerSid
    }
}

function Test-ObjectSecurityCompliance {
    # Program Files objects only (the ProgramData directories are verified with the runner's Test-RunnerTmpDirectory).
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.ObjectSecurity]$SecurityDescriptor,

        [Parameter(Mandatory = $true)]
        [ValidateSet('ProgramFilesDir', 'ProgramFilesFile')]
        [string]$Mode,

        [string]$TargetLabel = '<ObjectSecurity>',

        [string[]]$AllowedOwnerSids = @($script:SidAdmins.Value),

        [string[]]$ExtraTrustedWriteSids = @()
    )

    $isDirMode = ($Mode -eq 'ProgramFilesDir')
    $sidSystem = $script:SidSystem.Value
    $sidAdmins = $script:SidAdmins.Value
    $sidUsers = $script:SidUsers.Value

    $ownerSid = $SecurityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AllowedOwnerSids -notcontains $ownerSid) {
        throw "ACL owner mismatch on '$TargetLabel': expected [$($AllowedOwnerSids -join ', ')], actual '$ownerSid'."
    }
    if ($isDirMode -and -not $SecurityDescriptor.AreAccessRulesProtected) {
        throw "ACL inheritance is NOT disabled on '$TargetLabel' (AreAccessRulesProtected=False)."
    }

    $rules = @($SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) {
        throw "No access rules present on '$TargetLabel'."
    }

    $requiredInherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
    $rxRights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $allowedRxMask = $rxRights -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
    $satisfied = @{}

    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Prohibited non-Allow ACE ($($rule.AccessControlType)) found on '$TargetLabel' for SID '$sid'."
        }
        if ($ExtraTrustedWriteSids -contains $sid) {
            continue
        }
        if (@($sidSystem, $sidAdmins, $sidUsers) -notcontains $sid) {
            throw "Unexpected SID '$sid' found in Program Files ACL on '$TargetLabel'."
        }

        $rights = $rule.FileSystemRights
        $effectiveOnSelf = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0)
        $validInheritance = (-not $isDirMode) -or (
            (($rule.InheritanceFlags -band $requiredInherit) -eq $requiredInherit) -and
            (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit) -eq 0))

        if ($sid -eq $sidUsers) {
            $extraBits = ([int]$rights) -band (-bnot [int]$allowedRxMask)
            if ($extraBits -ne 0) {
                throw "Prohibited extra rights (0x$($extraBits.ToString('X'))) granted to Users ($sidUsers) on '$TargetLabel'."
            }
            if ($effectiveOnSelf -and $validInheritance -and (($rights -band $rxRights) -eq $rxRights)) {
                $satisfied[$sid] = $true
            }
        } elseif ($effectiveOnSelf -and $validInheritance -and (($rights -band $fullControl) -eq $fullControl)) {
            $satisfied[$sid] = $true
        }
    }

    foreach ($req in @(@($sidSystem, 'SYSTEM', 'FullControl'), @($sidAdmins, 'Administrators', 'FullControl'), @($sidUsers, 'Users', 'ReadAndExecute'))) {
        if (-not $satisfied.ContainsKey($req[0])) {
            throw "Missing $($req[1]) ($($req[0])) $($req[2]) ACE on '$TargetLabel'."
        }
    }

    return $true
}

function Test-RawSidAclCompliance {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [ValidateSet('ProgramFilesDir', 'ProgramFilesFile')]
        [string]$Mode,

        [string[]]$AllowedOwnerSids = @($script:SidAdmins.Value),

        [string[]]$ExtraTrustedWriteSids = @()
    )

    $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
    if ($Mode -eq 'ProgramFilesFile') {
        Test-PathSegmentChainNoReparsePoint -Path $Path
        if ($null -ne (Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) {
            throw "Zone.Identifier alternate data stream still present on '$Path'."
        }
        $sd = [System.IO.File]::GetAccessControl($Path, $sections)
    } else {
        Test-PathSegmentChainNoReparsePoint -Path $Path -RequireLeafDirectory -CheckChildren
        $sd = [System.IO.Directory]::GetAccessControl($Path, $sections)
    }

    return (Test-ObjectSecurityCompliance -SecurityDescriptor $sd -Mode $Mode -TargetLabel $Path -AllowedOwnerSids $AllowedOwnerSids -ExtraTrustedWriteSids $ExtraTrustedWriteSids)
}

function Install-RunnerPayload {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestDir,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins,
        [string[]]$AllowedOwnerSids = @($script:SidAdmins.Value),
        [string[]]$ExtraTrustedWriteSids = @()
    )

    $destRunner = Join-Path $DestDir 'Invoke-ElevatedRunner.ps1'
    $destCs = Join-Path $DestDir 'RunnerNative.cs'
    $destManifest = Join-Path $DestDir 'runner.json'

    Deploy-RunnerArtifact -SourcePath (Join-Path $SourceDir 'Invoke-ElevatedRunner.ps1') -DestPath $destRunner -OwnerSid $OwnerSid
    Deploy-RunnerArtifact -SourcePath (Join-Path $SourceDir 'RunnerNative.cs') -DestPath $destCs -OwnerSid $OwnerSid

    if ($WhatIfPreference) {
        return $null
    }

    # $script:RunnerProtocolVersion comes from the dot-sourced (vetted) runner at the top of this script.
    $protocol = [int]$script:RunnerProtocolVersion
    if ($protocol -lt 1) { throw "Invalid runner protocol version: $protocol" }

    $csBytes = [System.IO.File]::ReadAllBytes($destCs)
    $runnerSha256 = Get-BytesSha256Hex ([System.IO.File]::ReadAllBytes($destRunner))
    $nativeSha256 = Get-BytesSha256Hex $csBytes
    $dllName = "AgentElevation.Runner.$($nativeSha256.Substring(0, 16)).dll"
    $dllDest = Join-Path $DestDir $dllName
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $csOffset = if ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF) { 3 } else { 0 }
    $csText = $strictUtf8.GetString($csBytes, $csOffset, $csBytes.Length - $csOffset)

    $tempDll = Join-Path $DestDir ("AgentElevation.Runner.tmp.$([Guid]::NewGuid().ToString('N')).dll")
    try {
        Add-Type -TypeDefinition $csText -Language CSharp -OutputAssembly $tempDll
        Test-PathSegmentChainNoReparsePoint -Path $tempDll
        Set-HardenedInheritedFileAcl -Path $tempDll -OwnerSid $OwnerSid
        Test-PathSegmentChainNoReparsePoint -Path $dllDest -AllowMissing
        Move-Item -LiteralPath $tempDll -Destination $dllDest -Force
    } finally {
        Remove-Item -LiteralPath $tempDll -Force -ErrorAction SilentlyContinue
    }

    # Verify the compiled DLL loads cleanly from raw bytes
    $loadedAsm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($dllDest))
    if ($null -eq $loadedAsm.GetType('AgentElevation.RunnerNative', $false)) {
        throw "Precompiled runner assembly '$dllDest' is missing AgentElevation.RunnerNative."
    }

    # Remove stale precompiled runner DLLs
    foreach ($f in (New-Object System.IO.DirectoryInfo($DestDir)).GetFiles('AgentElevation.Runner.*.dll')) {
        if ($f.Name -ine $dllName -and ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            [System.IO.File]::Delete($f.FullName)
        }
    }

    # Write runner.json atomically without BOM
    $manifestJson = [ordered]@{ protocol = $protocol; runnerSha256 = $runnerSha256; nativeSha256 = $nativeSha256 } | ConvertTo-Json -Compress
    $tempManifest = Join-Path $DestDir ('runner.json.tmp.' + [Guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllText($tempManifest, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))
        Set-HardenedInheritedFileAcl -Path $tempManifest -OwnerSid $OwnerSid
        Test-PathSegmentChainNoReparsePoint -Path $destManifest -AllowMissing
        Move-Item -LiteralPath $tempManifest -Destination $destManifest -Force
    } finally {
        Remove-Item -LiteralPath $tempManifest -Force -ErrorAction SilentlyContinue
    }

    foreach ($artifact in @($destRunner, $destCs, $dllDest, $destManifest)) {
        Test-RawSidAclCompliance -Path $artifact -Mode 'ProgramFilesFile' -AllowedOwnerSids $AllowedOwnerSids -ExtraTrustedWriteSids $ExtraTrustedWriteSids | Out-Null
    }

    return [pscustomobject]@{
        Protocol     = $protocol
        RunnerSha256 = $runnerSha256
        NativeSha256 = $nativeSha256
        DllPath      = $dllDest
        ManifestPath = $destManifest
    }
}

function Get-HelperSourceHash {
    param([Parameter(Mandatory = $true)][string]$HelperDir)

    Test-PathSegmentChainNoReparsePoint -Path $HelperDir -RequireLeafDirectory -CheckChildren

    $di = New-Object System.IO.DirectoryInfo($HelperDir)
    $csFiles = @($di.GetFiles('*.cs') | Where-Object { $_.Extension -ieq '.cs' })
    if ($csFiles.Count -eq 0) {
        throw "No .cs source files found in helper directory: '$HelperDir'."
    }

    $entries = New-Object 'System.Collections.Generic.Dictionary[string, System.IO.FileInfo]' ([System.StringComparer]::Ordinal)
    $lowerNames = New-Object string[] $csFiles.Count
    for ($i = 0; $i -lt $csFiles.Count; $i++) {
        $fi = $csFiles[$i]
        if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ReparsePoint detected on helper source file: '$($fi.FullName)'."
        }
        Test-RunnerSourceFile -SourcePath $fi.FullName | Out-Null
        $lower = $fi.Name.ToLowerInvariant()
        if ($entries.ContainsKey($lower)) {
            throw "Duplicate case-insensitive helper source filename: '$($fi.Name)'."
        }
        $lowerNames[$i] = $lower
        $entries[$lower] = $fi
    }
    [Array]::Sort($lowerNames, [System.StringComparer]::Ordinal)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $sources = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($lower in $lowerNames) {
            $fi = $entries[$lower]
            $rawBytes = [System.IO.File]::ReadAllBytes($fi.FullName)
            if ($rawBytes.Length -lt 3 -or $rawBytes[0] -ne 0xEF -or $rawBytes[1] -ne 0xBB -or $rawBytes[2] -ne 0xBF) {
                throw "Source artifact '$($fi.FullName)' must have a UTF-8 BOM (EF BB BF)."
            }
            $sources.Add($strictUtf8.GetString($rawBytes, 3, $rawBytes.Length - 3)) | Out-Null

            $headerBytes = $utf8NoBom.GetBytes("$lower`n$($rawBytes.Length)`n")
            [void]$sha.TransformBlock($headerBytes, 0, $headerBytes.Length, $null, 0)
            if ($rawBytes.Length -gt 0) {
                [void]$sha.TransformBlock($rawBytes, 0, $rawBytes.Length, $null, 0)
            }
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
        Sources   = $sources.ToArray()
    }
}

function Test-HelperExecutableAssembly {
    param([Parameter(Mandatory = $true)][string]$ExePath)
    if (-not [System.IO.File]::Exists($ExePath)) {
        return $false
    }
    try {
        $attrs = [System.IO.File]::GetAttributes($ExePath)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
            ($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
            return $false
        }
        $asm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($ExePath))
        return ($null -ne $asm.GetType('AgentElevation.Program', $false) -and
                $null -ne $asm.GetType('AgentElevation.PreflightNative', $false) -and
                $null -ne $asm.GetType('AgentElevation.BrokerEngine', $false))
    } catch {
        return $false
    }
}

function Install-HelperExecutable {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$HelperDir,
        [Parameter(Mandatory = $true)][string]$DestDir,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins,
        [string[]]$AllowedOwnerSids = @($script:SidAdmins.Value),
        [string[]]$ExtraTrustedWriteSids = @()
    )

    $srcBundle = Get-HelperSourceHash -HelperDir $HelperDir
    $sha16 = $srcBundle.Sha16
    $exeName = "AgentElevation.Helper.$sha16.exe"
    $exeDest = Join-Path $DestDir $exeName

    Test-PathSegmentChainNoReparsePoint -Path $DestDir -RequireLeafDirectory -AllowMissing
    Test-PathSegmentChainNoReparsePoint -Path $exeDest -AllowMissing

    if (-not $PSCmdlet.ShouldProcess($exeDest, "Compile/verify hardened helper executable ($exeName)")) {
        return $null
    }
    if ($WhatIfPreference) {
        return $null
    }

    $skippedExisting = $false
    if ([System.IO.File]::Exists($exeDest) -and (Test-HelperExecutableAssembly -ExePath $exeDest)) {
        Set-HardenedInheritedFileAcl -Path $exeDest -OwnerSid $OwnerSid
        Test-RawSidAclCompliance -Path $exeDest -Mode 'ProgramFilesFile' -AllowedOwnerSids $AllowedOwnerSids -ExtraTrustedWriteSids $ExtraTrustedWriteSids | Out-Null
        $skippedExisting = $true
    } else {
        $tempExe = Join-Path $DestDir ("AgentElevation.Helper.tmp.$([Guid]::NewGuid().ToString('N')).exe")
        $cp = New-Object System.CodeDom.Compiler.CompilerParameters
        $cp.GenerateInMemory = $false
        $cp.GenerateExecutable = $true
        $cp.MainClass = 'AgentElevation.Program'
        $cp.OutputAssembly = $tempExe
        $cp.TreatWarningsAsErrors = $false
        foreach ($refAsm in @('System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll', 'System.Web.Extensions.dll')) {
            [void]$cp.ReferencedAssemblies.Add($refAsm)
        }

        $provider = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $cr = $provider.CompileAssemblyFromSource($cp, $srcBundle.Sources)
            $errs = @($cr.Errors | Where-Object { -not $_.IsWarning })
            if ($cr.Errors.HasErrors -or $errs.Count -gt 0) {
                $msg = ($errs | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
                if ([string]::IsNullOrWhiteSpace($msg)) {
                    $msg = 'Unknown C# compilation error.'
                }
                throw "Helper executable compilation failed:`n$msg"
            }

            Test-PathSegmentChainNoReparsePoint -Path $tempExe
            Set-HardenedInheritedFileAcl -Path $tempExe -OwnerSid $OwnerSid
            Test-PathSegmentChainNoReparsePoint -Path $exeDest -AllowMissing
            Move-Item -LiteralPath $tempExe -Destination $exeDest -Force
        } finally {
            $provider.Dispose()
            Remove-Item -LiteralPath $tempExe -Force -ErrorAction SilentlyContinue
        }

        if (-not (Test-HelperExecutableAssembly -ExePath $exeDest)) {
            throw "Precompiled helper executable '$exeDest' failed verification or is missing required AgentElevation types."
        }
        Test-RawSidAclCompliance -Path $exeDest -Mode 'ProgramFilesFile' -AllowedOwnerSids $AllowedOwnerSids -ExtraTrustedWriteSids $ExtraTrustedWriteSids | Out-Null
    }

    # Prune stale precompiled helper executables (tolerate locks if an older version is still running).
    foreach ($f in (New-Object System.IO.DirectoryInfo($DestDir)).GetFiles('AgentElevation.Helper.*.exe')) {
        if ($f.Name -match '^AgentElevation\.Helper\.[0-9a-fA-F]{16}\.exe$' -and
            $f.Name -ine $exeName -and
            ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            try {
                [System.IO.File]::Delete($f.FullName)
            } catch [System.UnauthorizedAccessException], [System.IO.IOException] {
                Write-Warning "Unable to remove stale helper executable '$($f.FullName)': $($_.Exception.Message)"
            }
        }
    }

    return [pscustomobject]@{
        Sha16           = $sha16
        ExeName         = $exeName
        ExePath         = $exeDest
        SkippedExisting = $skippedExisting
    }
}

function Invoke-StaleConsentCleanup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [int]$TargetPid = $script:StaleConsentPid
    )

    if ($TargetPid -le 0) {
        return
    }

    $proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        Write-Host "Orphaned consent.exe check: PID $TargetPid is not running."
        return
    }

    if ($proc.ProcessName -ine 'consent') {
        Write-Warning "PID $TargetPid is process '$($proc.ProcessName)', not 'consent'; skipping termination."
        return
    }

    if ($PSCmdlet.ShouldProcess("PID $TargetPid (consent.exe)", 'Terminate orphaned consent.exe process')) {
        try {
            Stop-Process -Id $TargetPid -Force -ErrorAction Stop
            Write-Host "Terminated orphaned consent.exe PID $TargetPid." -ForegroundColor Green
        } catch {
            Write-Warning "Unable to terminate orphaned consent.exe PID $TargetPid ($($_.Exception.Message)). Windows PPL/runtime protection may block termination even as Administrator; sign out or reboot Windows to clear PID $TargetPid and its leaked exebox-* desktop."
        }
    }
}

function Invoke-InstallElevationRunnerMain {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not (Test-IsAdministrator)) {
        if ($WhatIfPreference) {
            Write-Warning 'Not running as Administrator; continuing -WhatIf dry-run without modifying host paths.'
        } else {
            throw 'Install-ElevationRunner.ps1 must be run from an Administrator PowerShell window.'
        }
    }

    $sourceDir = Join-Path $PSScriptRoot 'runner'
    $helperDir = Join-Path $PSScriptRoot 'sidecars\broker\helper'

    Install-HardenedDirectory -Path $script:ProgramFilesDir -IncludeUsersReadExecute $true
    $installed = Install-RunnerPayload -SourceDir $sourceDir -DestDir $script:ProgramFilesDir
    $installedHelper = Install-HelperExecutable -HelperDir $helperDir -DestDir $script:ProgramFilesDir
    Install-HardenedDirectory -Path $script:ProgramDataDir -IncludeUsersReadExecute $false
    Install-HardenedDirectory -Path $script:ProgramDataTmpDir -IncludeUsersReadExecute $false
    Invoke-StaleConsentCleanup -TargetPid $script:StaleConsentPid

    if (-not $WhatIfPreference) {
        Test-RawSidAclCompliance -Path $script:ProgramFilesDir -Mode 'ProgramFilesDir' | Out-Null
        # ProgramData dirs: exactly the checks the runner enforces at run time (owner Administrators only), plus a child sweep.
        Test-RunnerTmpDirectory -TmpRoot $script:ProgramDataTmpDir -AgentElevationDir $script:ProgramDataDir -ExpectedOwnerSids @($script:SidAdmins.Value) | Out-Null
        foreach ($dir in @($script:ProgramDataDir, $script:ProgramDataTmpDir)) {
            Test-PathSegmentChainNoReparsePoint -Path $dir -RequireLeafDirectory -CheckChildren
        }

        Write-Host ''
        Write-Host '=== AgentElevation Host Bootstrap Verification ===' -ForegroundColor Green
        Write-Host "  [OK] $($script:ProgramFilesDir) (Owner=S-1-5-32-544, Protected=True, SYSTEM:F, Admins:F, Users:RX)"
        Write-Host "  [OK] $($script:RunnerDestPath) (Owner=S-1-5-32-544, Unblocked, Non-Reparse, Protocol=$($installed.Protocol))"
        Write-Host "  [OK] $($installed.DllPath) (Precompiled RunnerNative, Hash-Matched)"
        Write-Host "  [OK] $($installedHelper.ExePath) (Precompiled Helper EXE, Hash-Matched)"
        Write-Host "  [OK] $($installed.ManifestPath) (protocol=$($installed.Protocol), runner+native SHA-256)"
        Write-Host "  [OK] $($script:ProgramDataDir) (Owner=S-1-5-32-544, Protected=True, SYSTEM:F, Admins:F ONLY)"
        Write-Host "  [OK] $($script:ProgramDataTmpDir) (Owner=S-1-5-32-544, Protected=True, SYSTEM:F, Admins:F ONLY)"
    } else {
        Write-Host 'Dry-run (-WhatIf) completed. No host files or ACLs were modified.'
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    Invoke-InstallElevationRunnerMain
}