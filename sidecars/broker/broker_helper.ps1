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

$script:ExpectedRunnerProtocol = 2
$script:HelperRoot = $PSScriptRoot
$script:HelperCacheDir = $CacheDir

$script:ProductionTrustedAdminSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)

$script:ExpectedPipeSddl = 'D:P(D;;0x1f019f;;;NU)(A;;0x100000;;;OW)(A;;0x1f019f;;;SY)(A;;0x12019b;;;BA)'

$script:HelperReferencedAssemblies = @(
    'System.Windows.Forms',
    'System.Drawing',
    'System.Core',
    'System.Web.Extensions',
    ([System.Management.Automation.Runspaces.Runspace].Assembly.Location)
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

function Initialize-PreflightNative {
    [CmdletBinding()]
    param([string]$CacheDir = $script:HelperCacheDir)
    Initialize-BrokerHelperTypes -CacheDir $CacheDir
}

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

    if ($SessionId -eq 0) {
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = 'SessionId is 0 (non-interactive Services session).'
        }
    }
    if ($WinSta -cne 'WinSta0') {
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = "Window station is '$WinSta' (expected 'WinSta0')."
        }
    }
    if ($ThreadDesktop -cne 'Default') {
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = "Thread desktop is '$ThreadDesktop' (expected 'Default')."
        }
    }
    if (-not $ConnectOk -or $ConnectState -ne 0) {
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = "WTSConnectState is $ConnectState (ok=$ConnectOk; expected 0 WTSActive)."
        }
    }
    if (-not $InfoExOk -or $InfoExBytes -lt 20 -or $Level -ne 1 -or $SessionFlags -ne 1) {
        $flagDesc = switch ($SessionFlags) {
            0 { '0 (WTS_SESSIONSTATE_LOCK)' }
            -1 { '0xFFFFFFFF (WTS_SESSIONSTATE_UNKNOWN)' }
            default { "$SessionFlags" }
        }
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = "WTSSessionInfoEx validation failed (ok=$InfoExOk, bytes=$InfoExBytes, level=$Level, sessionFlags=$flagDesc)."
        }
    }
    if (-not $InputDesktopOk -or $InputDesktopName -cne 'Default') {
        $errNote = if ($InputDesktopError -eq 5) {
            'ERROR_ACCESS_DENIED (5): input desktop is locked on Winlogon or another Secure Desktop'
        } else {
            "name='$InputDesktopName', err=$InputDesktopError"
        }
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_SESSION_NOT_INTERACTIVE'
            exitCode = 1202
            detail   = "OpenInputDesktop check failed ($errNote)."
        }
    }

    return [pscustomobject]@{
        ok       = $true
        code     = 'OK'
        exitCode = 0
        detail   = 'Interactive WinSta0\Default unlocked.'
    }
}

function Test-RunnerPathSecurity {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$RunnerPath,
        [string[]]$TrustedOwnerSids = $script:ProductionTrustedAdminSids,
        [string[]]$TrustedWriteSids = $script:ProductionTrustedAdminSids,
        [string[]]$ProgramFilesDirs = @($env:ProgramFiles, ${env:ProgramFiles(x86)}),
        [int]$ExpectedProtocol = $script:ExpectedRunnerProtocol
    )

    $fail = {
        param([string]$msg)
        return [pscustomobject]@{
            ok       = $false
            code     = 'E_RUNNER_INVALID'
            exitCode = 1204
            detail   = $msg
        }
    }

    if ([string]::IsNullOrWhiteSpace($RunnerPath)) {
        return (& $fail 'RunnerPath must not be empty.')
    }
    if ($RunnerPath.StartsWith('\\')) {
        return (& $fail "RunnerPath '$RunnerPath' must not be a UNC or device path.")
    }
    if ($RunnerPath -notmatch '^[A-Za-z]:\\') {
        return (& $fail "RunnerPath '$RunnerPath' must be an absolute local drive path (e.g. C:\...).")
    }
    if ($RunnerPath -cne $RunnerPath.TrimEnd(' ', '.')) {
        return (& $fail "RunnerPath '$RunnerPath' must not contain trailing spaces or dots.")
    }
    if ($RunnerPath.Length -gt 3 -and $RunnerPath.Substring(2).Contains('\\')) {
        return (& $fail "RunnerPath '$RunnerPath' must not contain redundant '\\' separators.")
    }
    if ($RunnerPath.Length -gt 2 -and $RunnerPath.Substring(2).Contains(':')) {
        return (& $fail "RunnerPath '$RunnerPath' must not contain extra ':' characters or alternate data stream suffixes.")
    }
    if ($RunnerPath.Contains('/')) {
        return (& $fail "RunnerPath '$RunnerPath' must use canonical backslashes only.")
    }
    if ($RunnerPath.Length -gt 3 -and $RunnerPath.EndsWith('\')) {
        return (& $fail "RunnerPath '$RunnerPath' must not end with a trailing backslash.")
    }

    $rawParts = $RunnerPath.Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($rawParts -contains '..' -or $rawParts -contains '.') {
        return (& $fail "RunnerPath '$RunnerPath' must not contain '.' or '..' traversal segments.")
    }
    foreach ($part in $rawParts) {
        if ($part -cne $part.TrimEnd(' ', '.')) {
            return (& $fail "RunnerPath '$RunnerPath' must not contain path segments with trailing spaces or dots.")
        }
    }

    try {
        $fullPath = [System.IO.Path]::GetFullPath($RunnerPath).TrimEnd('\')
        $root = [System.IO.Path]::GetPathRoot($fullPath)
        if ($root -notmatch '^[A-Za-z]:\\$') {
            return (& $fail "Unsupported drive root '$root' for RunnerPath '$RunnerPath'.")
        }

        $driveInfo = New-Object System.IO.DriveInfo($root)
        if ($driveInfo.DriveType -eq [System.IO.DriveType]::Network -or $driveInfo.DriveType -eq [System.IO.DriveType]::Unknown) {
            return (& $fail "RunnerPath '$RunnerPath' resides on disallowed drive type '$($driveInfo.DriveType)'.")
        }

        $segments = New-Object 'System.Collections.Generic.List[string]'
        $segments.Add($root)
        if ($fullPath.Length -gt $root.Length) {
            $rel = $fullPath.Substring($root.Length)
            $parts = @($rel.Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries))
            $acc = $root.TrimEnd('\')
            foreach ($part in $parts) {
                $acc = "$acc\$part"
                $segments.Add($acc)
            }
        }

        if ($segments.Count -lt 2) {
            return (& $fail "RunnerPath '$RunnerPath' cannot be a drive root.")
        }

        $normProgramFiles = New-Object 'System.Collections.Generic.List[string]'
        foreach ($pf in $ProgramFilesDirs) {
            if (-not [string]::IsNullOrWhiteSpace($pf)) {
                $normProgramFiles.Add($pf.TrimEnd('\'))
            }
        }

        [int64]$dangerousMask = (
            [int64][System.Security.AccessControl.FileSystemRights]::WriteData -bor
            [int64][System.Security.AccessControl.FileSystemRights]::AppendData -bor
            [int64][System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
            [int64][System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [int64][System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [int64][System.Security.AccessControl.FileSystemRights]::Delete -bor
            [int64][System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [int64][System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
            [int64]0x02000000 -bor
            [int64]0x10000000 -bor
            [int64]0x40000000
        )

        $aclSections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access

        $checkLeafSecurity = {
            param([string]$leafPath)
            $lAttrs = [System.IO.File]::GetAttributes($leafPath)
            if (($lAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return "ReparsePoint detected at path segment '$leafPath'."
            }
            if (($lAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
                return "Runner artifact '$leafPath' is unexpectedly a directory."
            }
            $lAcl = [System.IO.File]::GetAccessControl($leafPath, $aclSections)
            $lOwner = $lAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($TrustedOwnerSids -notcontains $lOwner) {
                return "Untrusted owner SID '$lOwner' on '$leafPath'."
            }
            foreach ($rule in $lAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                    return "Disallowed $($rule.AccessControlType) ACE for SID '$($rule.IdentityReference.Value)' on '$leafPath'."
                }
                $sid = $rule.IdentityReference.Value
                if ($TrustedWriteSids -contains $sid) { continue }
                if (([int64]$rule.FileSystemRights -band $dangerousMask) -ne 0) {
                    return "Non-admin write/ACL ACE for SID '$sid' ($($rule.FileSystemRights)) on '$leafPath'."
                }
            }
            Initialize-PreflightNative
            if ([AgentElevation.PreflightNative]::HasZoneIdentifier($leafPath)) {
                return "Runner file '$leafPath' has blocked Zone.Identifier alternate data stream."
            }
            return $null
        }

        for ($i = 0; $i -lt $segments.Count; $i++) {
            $seg = $segments[$i]
            $isRoot = ($i -eq 0)
            $isLeaf = ($i -eq ($segments.Count - 1))
            $isImmediateParent = ($i -eq ($segments.Count - 2))

            if ($isLeaf) {
                if (-not [System.IO.File]::Exists($seg)) {
                    return (& $fail "Runner file does not exist: '$seg'.")
                }
                $leafErr = & $checkLeafSecurity $seg
                if ($leafErr) { return (& $fail $leafErr) }
                continue
            }

            if (-not [System.IO.Directory]::Exists($seg)) {
                return (& $fail "Runner ancestor directory does not exist: '$seg'.")
            }

            $attrs = [System.IO.File]::GetAttributes($seg)
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return (& $fail "ReparsePoint detected at path segment '$seg'.")
            }

            $acl = [System.IO.Directory]::GetAccessControl($seg, $aclSections)
            $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($TrustedOwnerSids -notcontains $ownerSid) {
                return (& $fail "Untrusted owner SID '$ownerSid' on '$seg'.")
            }

            if ($isImmediateParent -and (-not $acl.AreAccessRulesProtected)) {
                return (& $fail "ACL inheritance must be disabled on immediate parent directory '$seg'.")
            }

            $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
            foreach ($rule in $rules) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                    return (& $fail "Disallowed $($rule.AccessControlType) ACE for SID '$($rule.IdentityReference.Value)' on '$seg'.")
                }

                if ($isRoot -and ($segments.Count -gt 2)) {
                    continue
                }

                $sid = $rule.IdentityReference.Value
                if ($TrustedWriteSids -contains $sid) {
                    continue
                }

                $isIntermediate = (-not $isImmediateParent) -and (-not $isRoot)
                if ($isIntermediate -and $sid -eq 'S-1-3-0') {
                    $isInheritOnly = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
                    if ($isInheritOnly -and ($normProgramFiles -contains $seg.TrimEnd('\'))) {
                        continue
                    }
                }

                [int64]$rightsVal = [int64]$rule.FileSystemRights
                if (($rightsVal -band $dangerousMask) -ne 0) {
                    return (& $fail "Non-admin write/ACL ACE for SID '$sid' ($($rule.FileSystemRights)) on '$seg'.")
                }
            }
        }

        # Verify runner installation completeness & protocol match (runner.json + RunnerNative.cs)
        $outdatedMsg = 'Runner outdated or incomplete: re-run Install-ElevationRunner.ps1'
        $runnerDir = [System.IO.Path]::GetDirectoryName($fullPath)
        $nativeCsPath = [System.IO.Path]::Combine($runnerDir, 'RunnerNative.cs')
        $manifestPath = [System.IO.Path]::Combine($runnerDir, 'runner.json')

        if (-not [System.IO.File]::Exists($nativeCsPath) -or -not [System.IO.File]::Exists($manifestPath)) {
            return (& $fail $outdatedMsg)
        }

        foreach ($sibling in @($nativeCsPath, $manifestPath)) {
            $sibErr = & $checkLeafSecurity $sibling
            if ($sibErr) { return (& $fail $sibErr) }
        }

        $manifestBytes = [System.IO.File]::ReadAllBytes($manifestPath)
        if ($manifestBytes.Length -eq 0 -or $manifestBytes.Length -gt 65536) {
            return (& $fail $outdatedMsg)
        }
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        try {
            $manifestObj = ($strictUtf8.GetString($manifestBytes)) | ConvertFrom-Json -ErrorAction Stop
        } catch {
            return (& $fail $outdatedMsg)
        }
        if ($null -eq $manifestObj -or
            -not $manifestObj.PSObject.Properties['protocol'] -or
            -not $manifestObj.PSObject.Properties['runnerSha256'] -or
            -not $manifestObj.PSObject.Properties['nativeSha256']) {
            return (& $fail $outdatedMsg)
        }
        $protoVal = $manifestObj.protocol
        if (-not ($protoVal -is [int] -or $protoVal -is [long]) -or ([int]$protoVal -ne $ExpectedProtocol)) {
            return (& $fail $outdatedMsg)
        }
        $expRunnerSha = [string]$manifestObj.runnerSha256
        $expNativeSha = [string]$manifestObj.nativeSha256
        if ($expRunnerSha -notmatch '^[0-9a-fA-F]{64}$' -or $expNativeSha -notmatch '^[0-9a-fA-F]{64}$') {
            return (& $fail $outdatedMsg)
        }
        $actRunnerSha = Get-HelperBytesSha256Hex ([System.IO.File]::ReadAllBytes($fullPath))
        $actNativeSha = Get-HelperBytesSha256Hex ([System.IO.File]::ReadAllBytes($nativeCsPath))
        if ($actRunnerSha -ine $expRunnerSha -or $actNativeSha -ine $expNativeSha) {
            return (& $fail $outdatedMsg)
        }
    } catch {
        return (& $fail "RunnerPath '$RunnerPath' validation error: $($_.Exception.Message)")
    }

    return [pscustomobject]@{
        ok       = $true
        code     = 'OK'
        exitCode = 0
        detail   = 'Runner path, ancestry, raw-SID ACLs, and protocol manifest verified.'
    }
}

function Invoke-PreflightCheck {
    [CmdletBinding()]
    param(
        [string]$RunnerPath = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1'
    )

    Initialize-PreflightNative

    $win32 = [AgentElevation.PreflightNative]::ProbeSessionState()
    $sessionRes = Evaluate-PreflightState `
        -SessionId $win32.SessionId `
        -WinSta $win32.WinSta `
        -ThreadDesktop $win32.ThreadDesktop `
        -ConnectOk $win32.ConnectOk `
        -ConnectState $win32.ConnectState `
        -InfoExOk $win32.InfoExOk `
        -InfoExBytes $win32.InfoExBytes `
        -Level $win32.Level `
        -SessionFlags $win32.SessionFlags `
        -InputDesktopOk $win32.InputDesktopOk `
        -InputDesktopName $win32.InputDesktopName `
        -InputDesktopError $win32.InputDesktopError

    if (-not $sessionRes.ok) {
        return $sessionRes
    }

    $aclRes = Test-RunnerPathSecurity -RunnerPath $RunnerPath
    if (-not $aclRes.ok) {
        return $aclRes
    }

    return [pscustomobject]@{
        ok       = $true
        code     = 'OK'
        exitCode = 0
        detail   = 'Interactive WinSta0\Default unlocked and runner ACL verified.'
    }
}

function Initialize-InteractiveBrokerTypes {
    [CmdletBinding()]
    param([string]$CacheDir = $script:HelperCacheDir)

    Initialize-BrokerHelperTypes -CacheDir $CacheDir
}

function New-HardenedPipeSecurity {
    [CmdletBinding()]
    [OutputType([System.IO.Pipes.PipeSecurity])]
    param()

    Initialize-InteractiveBrokerTypes
    return [AgentElevation.PipeSecurityFactory]::CreateHardenedPipeSecurity()
}

function Send-AntigravityToastNotification {
    [CmdletBinding()]
    param(
        [string]$RequestId = '',
        [string]$Reason = '',
        [string]$Message = 'Windows UAC approval prompt is ready on your desktop.'
    )

    try {
        $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
        $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $null = [Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime]

        $escTitle = [System.Security.SecurityElement]::Escape('Elevation Request Approved — Windows UAC Ready')
        $bodyText = if ([string]::IsNullOrWhiteSpace($Reason)) { $Message } else { "$Message ($Reason)" }
        $escBody = [System.Security.SecurityElement]::Escape($bodyText)

        $xmlStr = "<toast><visual><binding template='ToastGeneric'><text>$escTitle</text><text>$escBody</text></binding></visual></toast>"
        $doc = New-Object Windows.Data.Xml.Dom.XmlDocument
        $doc.LoadXml($xmlStr)

        $toast = New-Object Windows.UI.Notifications.ToastNotification($doc)
        $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('electron.app.Antigravity')
        $notifier.Show($toast)
    } catch {
        # Best-effort toast fallback; ignore errors in non-interactive or policy-restricted sessions
    }
}

function New-BrokerEngine {
    [CmdletBinding()]
    param(
        [scriptblock]$PreflightOverride,
        [scriptblock]$UacLauncherOverride,
        [string]$DefaultRunnerPath = (Get-Variable -Name RunnerPath -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    )

    Initialize-InteractiveBrokerTypes

    if ([string]::IsNullOrWhiteSpace($DefaultRunnerPath)) {
        $DefaultRunnerPath = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1'
    }
    $script:BrokerDefaultRunnerPath = $DefaultRunnerPath

    # Requests carry their own runner path; phases without a request (e.g. the reminder
    # session check) fall back to the -RunnerPath this helper was launched with.
    $pfScript = if ($null -ne $PreflightOverride) {
        {
            param([string]$rp)
            $target = if ([string]::IsNullOrWhiteSpace($rp)) { $DefaultRunnerPath } else { $rp }
            $r = & $PreflightOverride $target
            return [object[]]@([bool]$r.ok, [string]$r.code, [int]$r.exitCode, [string]$r.detail)
        }.GetNewClosure()
    } else {
        # Not a closure: it must resolve script-scope functions (Invoke-PreflightCheck).
        {
            param([string]$rp)
            $target = if ([string]::IsNullOrWhiteSpace($rp)) { $script:BrokerDefaultRunnerPath } else { $rp }
            $r = Invoke-PreflightCheck -RunnerPath $target
            return [object[]]@([bool]$r.ok, [string]$r.code, [int]$r.exitCode, [string]$r.detail)
        }
    }
    $pfFunc = [System.Func[string, object[]]]$pfScript

    $uacFunc = $null
    if ($null -ne $UacLauncherOverride) {
        $uacScript = {
            param($reqData, $pipeName, $pipeSec, $hwnd)
            return [int](& $UacLauncherOverride $reqData $pipeName $pipeSec $hwnd)
        }.GetNewClosure()
        $uacFunc = [System.Func[AgentElevation.BrokerRequestData, string, System.IO.Pipes.PipeSecurity, IntPtr, int]]$uacScript
    }

    return New-Object AgentElevation.BrokerEngine($pfFunc, $uacFunc)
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
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $line = ($buildRes | ConvertTo-Json -Compress) + "`n"
        $bytes = $utf8.GetBytes($line)
        $stdout = [Console]::OpenStandardOutput()
        $stdout.Write($bytes, 0, $bytes.Length)
        $stdout.Flush()
        exit 0
    }

    if ($PreflightOnly) {
        try {
            Initialize-PreflightNative -CacheDir $CacheDir
            $res = Invoke-PreflightCheck -RunnerPath $RunnerPath
            $json = [AgentElevation.PreflightNative]::FormatPreflightJson([bool]$res.ok, [string]$res.code, [int]$res.exitCode, [string]$res.detail)
            [AgentElevation.PreflightNative]::WriteStdoutUtf8Line($json)
        } catch {
            try {
                Initialize-PreflightNative -CacheDir $CacheDir
                $json = [AgentElevation.PreflightNative]::FormatPreflightJson($false, 'E_RUNNER_INVALID', 1204, $_.Exception.Message)
                [AgentElevation.PreflightNative]::WriteStdoutUtf8Line($json)
            } catch {
                $utf8 = New-Object System.Text.UTF8Encoding($false)
                $fallback = '{"ok":false,"code":"E_RUNNER_INVALID","exitCode":1204,"detail":"Preflight initialization failed."}' + "`n"
                $bytes = $utf8.GetBytes($fallback)
                $stdout = [Console]::OpenStandardOutput()
                $stdout.Write($bytes, 0, $bytes.Length)
                $stdout.Flush()
            }
        }
        exit 0
    }

    Initialize-InteractiveBrokerTypes -CacheDir $CacheDir
    $engine = New-BrokerEngine
    $engine.StartStdinReaderThread($null)
    $exitCode = $engine.RunMainLoop()
    exit $exitCode
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BrokerHelperMain -PreflightOnly:$PreflightOnly -BuildCache:$BuildCache -RunnerPath $RunnerPath -CacheDir $CacheDir
}
