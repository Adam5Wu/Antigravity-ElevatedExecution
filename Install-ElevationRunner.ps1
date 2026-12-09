#Requires -Version 5.1
<#
.SYNOPSIS
    One-time elevated bootstrap for the High-IL Antigravity elevation runner.
.DESCRIPTION
    Creates and hardens C:\Program Files\AgentElevation\ and
    C:\ProgramData\AgentElevation\tmp\ with raw-SID ACLs and disabled inheritance,
    deploys and unblocks runner\Invoke-ElevatedRunner.ps1, optionally reaps an
    orphaned consent.exe PID when -StaleConsentPid is specified, and performs
    raw-SID self-verification.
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
$script:SidTrustedInst  = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

function Test-IsAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PathNoReparsePoint {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not ([System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path))) {
        return $false
    }
    $attrs = [System.IO.File]::GetAttributes($Path)
    return (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)
}

function Assert-AncestryNoReparsePoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [switch]$CheckChildren
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'Path must not be empty.'
    }
    if ($Path -notmatch '^[A-Za-z]:\\' -or -not [System.IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')) {
        throw "Path '$Path' must be a rooted local path."
    }

    $rawParts = $Path.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($rawParts -contains '..') {
        throw "Path '$Path' must not contain '..' traversal segments."
    }

    $fullPath = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($fullPath)

    if ($fullPath.Length -le $root.Length) {
        $segments = @($root)
    } else {
        $rel = $fullPath.Substring($root.Length)
        $parts = @($rel.Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries))
        $segments = New-Object System.Collections.Generic.List[string]
        $segments.Add($root)
        $acc = $root.TrimEnd('\')
        foreach ($p in $parts) {
            $acc = "$acc\$p"
            $segments.Add($acc)
        }
    }

    for ($i = 0; $i -lt $segments.Count; $i++) {
        $seg = $segments[$i]
        $existsDir = [System.IO.Directory]::Exists($seg)
        $existsFile = [System.IO.File]::Exists($seg)
        if (-not $existsDir -and -not $existsFile) {
            continue
        }

        $attrs = [System.IO.File]::GetAttributes($seg)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ReparsePoint detected at path segment '$seg'."
        }

        if ($i -lt ($segments.Count - 1) -and -not $existsDir) {
            throw "Intermediate path segment '$seg' is not a directory."
        }
    }

    if ($CheckChildren -and [System.IO.Directory]::Exists($fullPath)) {
        $di = New-Object System.IO.DirectoryInfo($fullPath)
        foreach ($child in $di.GetFileSystemInfos()) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "ReparsePoint detected on child item '$($child.FullName)'."
            }
        }
    }
}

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

    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $fullSids = New-Object 'System.Collections.Generic.List[System.Security.Principal.SecurityIdentifier]'
    $fullSids.Add($script:SidSystem)
    $fullSids.Add($script:SidAdmins)
    foreach ($es in $ExtraWriteSids) {
        if ($null -ne $es -and $es.Value -ne $script:SidSystem.Value -and $es.Value -ne $script:SidAdmins.Value) {
            $fullSids.Add($es)
        }
    }
    foreach ($fsid in $fullSids) {
        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $fsid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    }

    if ($IncludeUsersReadExecute) {
        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $script:SidUsers, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inherit, $prop, $allow)))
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

    Assert-AncestryNoReparsePoint -Path $Path -CheckChildren
    if ([System.IO.File]::Exists($Path)) {
        throw "Target directory path '$Path' exists as a regular file."
    }

    $desc = if ($IncludeUsersReadExecute) {
        'Create/harden directory (Owner=Administrators, inheritance disabled, SYSTEM:F, Administrators:F, Users:RX)'
    } else {
        'Create/harden admin-only directory (Owner=Administrators, inheritance disabled, SYSTEM:F, Administrators:F ONLY)'
    }

    if ($PSCmdlet.ShouldProcess($Path, $desc)) {
        $ds = New-HardenedDirectorySecurity -IncludeUsersReadExecute:$IncludeUsersReadExecute -OwnerSid $OwnerSid -ExtraWriteSids $ExtraWriteSids
        if (-not (Test-Path -LiteralPath $Path)) {
            [System.IO.Directory]::CreateDirectory($Path, $ds) | Out-Null
            Assert-AncestryNoReparsePoint -Path $Path -CheckChildren
        } else {
            Assert-AncestryNoReparsePoint -Path $Path -CheckChildren
            [System.IO.Directory]::SetAccessControl($Path, $ds)
        }
    }
}

function Get-BytesSha256Hex {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Test-RunnerSourceFile {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )

    Assert-AncestryNoReparsePoint -Path $SourcePath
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
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestPath,

        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins
    )

    Test-RunnerSourceFile -SourcePath $SourcePath | Out-Null
    Assert-AncestryNoReparsePoint -Path $DestPath

    if ($PSCmdlet.ShouldProcess($DestPath, "Deploy, unblock, and harden runner artifact from '$SourcePath'")) {
        Copy-Item -LiteralPath $SourcePath -Destination $DestPath -Force
        Assert-AncestryNoReparsePoint -Path $DestPath
        Unblock-File -LiteralPath $DestPath
        Set-HardenedInheritedFileAcl -Path $DestPath -OwnerSid $OwnerSid
    }
}

function Test-ObjectSecurityCompliance {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.ObjectSecurity]$SecurityDescriptor,

        [Parameter(Mandatory = $true)]
        [ValidateSet('ProgramFilesDir', 'ProgramFilesFile', 'ProgramDataAdminOnly')]
        [string]$Mode,

        [string]$TargetLabel = '<ObjectSecurity>',

        [string[]]$AllowedOwnerSids = @('S-1-5-32-544'),

        [string[]]$ExtraTrustedWriteSids = @()
    )

    $ownerSid = $SecurityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AllowedOwnerSids -notcontains $ownerSid) {
        throw "ACL owner mismatch on '$TargetLabel': expected [$($AllowedOwnerSids -join ', ')], actual '$ownerSid'."
    }

    if ($Mode -eq 'ProgramFilesDir' -or $Mode -eq 'ProgramDataAdminOnly') {
        if (-not $SecurityDescriptor.AreAccessRulesProtected) {
            throw "ACL inheritance is NOT disabled on '$TargetLabel' (AreAccessRulesProtected=False)."
        }
    }

    $rules = @($SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) {
        throw "No access rules present on '$TargetLabel'."
    }

    $isDirMode = ($Mode -eq 'ProgramFilesDir' -or $Mode -eq 'ProgramDataAdminOnly')
    $requiredInherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit

    $hasSystemFull = $false
    $hasAdminsFull = $false
    $hasUsersRx = $false

    $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
    $rxRights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $allowedRxMask = $rxRights -bor [System.Security.AccessControl.FileSystemRights]::Synchronize

    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Prohibited non-Allow ACE ($($rule.AccessControlType)) found on '$TargetLabel' for SID '$($rule.IdentityReference.Value)'."
        }

        $sid = $rule.IdentityReference.Value
        $rights = $rule.FileSystemRights
        $isEffectiveOnSelf = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0)
        $hasValidInheritance = $true
        if ($isDirMode) {
            $hasValidInheritance = (
                (($rule.InheritanceFlags -band $requiredInherit) -eq $requiredInherit) -and
                (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit) -eq 0)
            )
        }

        if ($ExtraTrustedWriteSids -contains $sid) {
            continue
        }

        if ($Mode -eq 'ProgramDataAdminOnly') {
            if ($sid -ne 'S-1-5-18' -and $sid -ne 'S-1-5-32-544') {
                throw "Prohibited SID '$sid' found in admin-only ACL on '$TargetLabel'."
            }
        } else {
            if ($sid -ne 'S-1-5-18' -and $sid -ne 'S-1-5-32-544' -and $sid -ne 'S-1-5-32-545') {
                throw "Unexpected SID '$sid' found in Program Files ACL on '$TargetLabel'."
            }
        }

        if ($sid -eq 'S-1-5-18' -and $isEffectiveOnSelf -and $hasValidInheritance -and (($rights -band $fullControl) -eq $fullControl)) {
            $hasSystemFull = $true
        } elseif ($sid -eq 'S-1-5-32-544' -and $isEffectiveOnSelf -and $hasValidInheritance -and (($rights -band $fullControl) -eq $fullControl)) {
            $hasAdminsFull = $true
        } elseif ($sid -eq 'S-1-5-32-545') {
            $extraBits = ([int]$rights) -band (-bnot [int]$allowedRxMask)
            if ($extraBits -ne 0) {
                throw "Prohibited extra rights (0x$($extraBits.ToString('X'))) granted to Users (S-1-5-32-545) on '$TargetLabel'."
            }
            if ($isEffectiveOnSelf -and $hasValidInheritance -and (($rights -band $rxRights) -eq $rxRights)) {
                $hasUsersRx = $true
            }
        }
    }

    if (-not $hasSystemFull) {
        throw "Missing SYSTEM (S-1-5-18) FullControl ACE on '$TargetLabel'."
    }
    if (-not $hasAdminsFull) {
        throw "Missing Administrators (S-1-5-32-544) FullControl ACE on '$TargetLabel'."
    }
    if ($Mode -ne 'ProgramDataAdminOnly' -and -not $hasUsersRx) {
        throw "Missing Users (S-1-5-32-545) ReadAndExecute ACE on '$TargetLabel'."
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
        [ValidateSet('ProgramFilesDir', 'ProgramFilesFile', 'ProgramDataAdminOnly')]
        [string]$Mode,

        [string[]]$AllowedOwnerSids = @('S-1-5-32-544'),

        [string[]]$ExtraTrustedWriteSids = @()
    )

    if ($Mode -eq 'ProgramFilesFile') {
        Assert-AncestryNoReparsePoint -Path $Path
        if (-not [System.IO.File]::Exists($Path)) {
            throw "Target file does not exist: '$Path'."
        }
        $zoneStream = Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
        if ($null -ne $zoneStream) {
            throw "Zone.Identifier alternate data stream still present on '$Path'."
        }
        $sd = [System.IO.File]::GetAccessControl(
            $Path,
            [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
        )
    } else {
        Assert-AncestryNoReparsePoint -Path $Path -CheckChildren
        if (-not [System.IO.Directory]::Exists($Path)) {
            throw "Target directory does not exist: '$Path'."
        }
        $sd = [System.IO.Directory]::GetAccessControl(
            $Path,
            [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
        )
    }

    return (Test-ObjectSecurityCompliance -SecurityDescriptor $sd -Mode $Mode -TargetLabel $Path -AllowedOwnerSids $AllowedOwnerSids -ExtraTrustedWriteSids $ExtraTrustedWriteSids)
}

function Install-RunnerPayload {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestDir,
        [System.Security.Principal.SecurityIdentifier]$OwnerSid = $script:SidAdmins,
        [string[]]$AllowedOwnerSids = @('S-1-5-32-544'),
        [string[]]$ExtraTrustedWriteSids = @()
    )

    $sourceRunner = Join-Path $SourceDir 'Invoke-ElevatedRunner.ps1'
    $sourceCs = Join-Path $SourceDir 'RunnerNative.cs'
    $destRunner = Join-Path $DestDir 'Invoke-ElevatedRunner.ps1'
    $destCs = Join-Path $DestDir 'RunnerNative.cs'
    $destManifest = Join-Path $DestDir 'runner.json'

    Deploy-RunnerArtifact -SourcePath $sourceRunner -DestPath $destRunner -OwnerSid $OwnerSid
    Deploy-RunnerArtifact -SourcePath $sourceCs -DestPath $destCs -OwnerSid $OwnerSid

    if ($WhatIfPreference) {
        return $null
    }

    . $sourceRunner
    $protocol = [int]$script:RunnerProtocolVersion
    if ($protocol -lt 1) { throw "Invalid runner protocol version: $protocol" }

    $runnerBytes = [System.IO.File]::ReadAllBytes($destRunner)
    $csBytes = [System.IO.File]::ReadAllBytes($destCs)
    $runnerSha256 = Get-BytesSha256Hex $runnerBytes
    $nativeSha256 = Get-BytesSha256Hex $csBytes
    $sha16 = $nativeSha256.Substring(0, 16)

    $dllName = "AgentElevation.Runner.$sha16.dll"
    $dllDest = Join-Path $DestDir $dllName
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $csOffset = if ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF) { 3 } else { 0 }
    $csText = $strictUtf8.GetString($csBytes, $csOffset, $csBytes.Length - $csOffset)

    $tempDll = Join-Path $DestDir ("AgentElevation.Runner.$sha16.tmp." + [Guid]::NewGuid().ToString('N') + '.dll')
    try {
        Add-Type -TypeDefinition $csText -Language CSharp -ReferencedAssemblies @('System.Core') -OutputAssembly $tempDll
        Assert-AncestryNoReparsePoint -Path $tempDll
        Set-HardenedInheritedFileAcl -Path $tempDll -OwnerSid $OwnerSid
        Assert-AncestryNoReparsePoint -Path $dllDest
        Move-Item -LiteralPath $tempDll -Destination $dllDest -Force
    } finally {
        if (Test-Path -LiteralPath $tempDll) {
            Remove-Item -LiteralPath $tempDll -Force -ErrorAction SilentlyContinue
        }
    }

    # Verify the compiled DLL loads cleanly from raw bytes
    $loadedAsm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($dllDest))
    if ($null -eq $loadedAsm.GetType('AgentElevation.RunnerNative', $false)) {
        throw "Precompiled runner assembly '$dllDest' is missing AgentElevation.RunnerNative."
    }

    # Remove stale precompiled runner DLLs
    $di = New-Object System.IO.DirectoryInfo($DestDir)
    foreach ($f in $di.GetFiles('AgentElevation.Runner.*.dll')) {
        if ($f.Name -ine $dllName -and ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            [System.IO.File]::Delete($f.FullName)
        }
    }

    # Write runner.json atomically without BOM
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $manifestObj = [ordered]@{
        protocol     = $protocol
        runnerSha256 = $runnerSha256
        nativeSha256 = $nativeSha256
    }
    $tempManifest = Join-Path $DestDir ('runner.json.tmp.' + [Guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllText($tempManifest, ($manifestObj | ConvertTo-Json -Compress), $utf8NoBom)
        Set-HardenedInheritedFileAcl -Path $tempManifest -OwnerSid $OwnerSid
        Assert-AncestryNoReparsePoint -Path $destManifest
        Move-Item -LiteralPath $tempManifest -Destination $destManifest -Force
    } finally {
        if (Test-Path -LiteralPath $tempManifest) {
            Remove-Item -LiteralPath $tempManifest -Force -ErrorAction SilentlyContinue
        }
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
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $taskkillExe = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            $output = & $taskkillExe /F /PID $TargetPid 2>&1
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }

        if ($exitCode -eq 0) {
            Write-Host "Terminated orphaned consent.exe PID $TargetPid." -ForegroundColor Green
        } else {
            $msg = (@($output) -join ' ').Trim()
            Write-Warning "Unable to terminate orphaned consent.exe PID $TargetPid (exit $exitCode`: $msg). Windows PPL/runtime protection may block termination even as Administrator; sign out or reboot Windows to clear PID $TargetPid and its leaked exebox-* desktop."
        }
    }
}

function Invoke-InstallElevationRunnerMain {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    Set-StrictMode -Version Latest

    if (-not (Test-IsAdministrator)) {
        if ($WhatIfPreference) {
            Write-Warning 'Not running as Administrator; continuing -WhatIf dry-run without modifying host paths.'
        } else {
            throw 'Install-ElevationRunner.ps1 must be run from an Administrator PowerShell window.'
        }
    }

    $sourceDir = Join-Path $PSScriptRoot 'runner'

    Install-HardenedDirectory -Path $script:ProgramFilesDir -IncludeUsersReadExecute $true
    $installed = Install-RunnerPayload -SourceDir $sourceDir -DestDir $script:ProgramFilesDir
    Install-HardenedDirectory -Path $script:ProgramDataDir -IncludeUsersReadExecute $false
    Install-HardenedDirectory -Path $script:ProgramDataTmpDir -IncludeUsersReadExecute $false
    Invoke-StaleConsentCleanup -TargetPid $script:StaleConsentPid

    if (-not $WhatIfPreference) {
        Test-RawSidAclCompliance -Path $script:ProgramFilesDir -Mode 'ProgramFilesDir' | Out-Null
        Test-RawSidAclCompliance -Path $script:ProgramDataDir -Mode 'ProgramDataAdminOnly' | Out-Null
        Test-RawSidAclCompliance -Path $script:ProgramDataTmpDir -Mode 'ProgramDataAdminOnly' | Out-Null

        Write-Host ''
        Write-Host '=== AgentElevation Host Bootstrap Verification ===' -ForegroundColor Green
        Write-Host "  [OK] $($script:ProgramFilesDir) (Owner=S-1-5-32-544, Protected=True, SYSTEM:F, Admins:F, Users:RX)"
        Write-Host "  [OK] $($script:RunnerDestPath) (Owner=S-1-5-32-544, Unblocked, Non-Reparse, Protocol=$($installed.Protocol))"
        Write-Host "  [OK] $($installed.DllPath) (Precompiled RunnerNative, Hash-Matched)"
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
