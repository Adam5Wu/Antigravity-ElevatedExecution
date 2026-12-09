#Requires -Version 5.1
<#
.SYNOPSIS
    Unified High-IL PowerShell 5.1 execution runner for Antigravity elevated tasks.
.DESCRIPTION
    Hardens process environment and isolated temp storage before Add-Type, connects
    to the Medium-IL Named Pipe server, verifies caller PID and StartTime, reads and
    SHA-256-verifies the frozen manifest once, writes script.ps1 verbatim with UTF-8
    BOM, runs child powershell.exe inside a Win32 Job Object (without
    KILL_ON_JOB_CLOSE), pumps stdout/stderr with per-line and idle-flush zh-CN
    decoding plus 500 ms heartbeats, and terminates the full job tree on pipe Kill.
#>
[CmdletBinding()]
param(
    [string]$PipeName = '',
    [int]$CallerPid = 0,
    [long]$CallerStart = 0,
    [string]$ManifestFile = '',
    [string]$ManifestSha256 = ''
)

Set-StrictMode -Version Latest

$script:RunnerProtocolVersion      = 2
$script:RunnerDir                  = $PSScriptRoot
$script:ProductionAgentElevationDir = 'C:\ProgramData\AgentElevation'
$script:ProductionTmpRoot           = 'C:\ProgramData\AgentElevation\tmp'
$script:ProductionLastErrorLog      = 'C:\ProgramData\AgentElevation\tmp\last-error.log'
$script:MaxManifestBytes            = 10485760
$script:StaleRunAgeHours            = 24

function Test-PathSegmentChainNoReparsePoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [switch]$RequireLeafDirectory
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'RUNNER_ERROR:Path must not be empty.'
    }
    if ($Path -notmatch '^[A-Za-z]:\\' -or -not [System.IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')) {
        throw "RUNNER_ERROR:Path '$Path' must be a rooted local non-UNC path."
    }

    $rawParts = $Path.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($rawParts -contains '..') {
        throw "RUNNER_ERROR:Path '$Path' must not contain '..' traversal segments."
    }

    $fullPath = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($fullPath)
    if ($root -notmatch '^[A-Za-z]:\\$') {
        throw "RUNNER_ERROR:Unsupported drive root '$root' for path '$Path'."
    }

    $driveInfo = New-Object System.IO.DriveInfo($root)
    if ($driveInfo.DriveType -eq [System.IO.DriveType]::Network -or $driveInfo.DriveType -eq [System.IO.DriveType]::Unknown) {
        throw "RUNNER_ERROR:Path '$Path' resides on disallowed drive type '$($driveInfo.DriveType)'."
    }

    $segments = New-Object System.Collections.Generic.List[string]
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

    for ($i = 0; $i -lt $segments.Count; $i++) {
        $seg = $segments[$i]
        $isDir = [System.IO.Directory]::Exists($seg)
        $isFile = [System.IO.File]::Exists($seg)
        if (-not $isDir -and -not $isFile) {
            throw "RUNNER_ERROR:Path segment does not exist: '$seg'."
        }

        $attrs = [System.IO.File]::GetAttributes($seg)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "RUNNER_ERROR:ReparsePoint detected at '$seg'."
        }

        $isLast = ($i -eq ($segments.Count - 1))
        if (-not $isLast -or $RequireLeafDirectory) {
            if (-not $isDir) {
                throw "RUNNER_ERROR:Expected directory at '$seg'."
            }
        } else {
            if ($isDir) {
                throw "RUNNER_ERROR:Expected regular file at '$seg', found directory."
            }
        }
    }
}

function Test-RunnerTmpDirectory {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$TmpRoot = $script:ProductionTmpRoot,
        [string]$AgentElevationDir = $script:ProductionAgentElevationDir,
        [string[]]$ExpectedOwnerSids = @('S-1-5-18', 'S-1-5-32-544'),
        [string[]]$ExpectedAccessSids = @('S-1-5-18', 'S-1-5-32-544')
    )

    Test-PathSegmentChainNoReparsePoint -Path $AgentElevationDir -RequireLeafDirectory
    Test-PathSegmentChainNoReparsePoint -Path $TmpRoot -RequireLeafDirectory

    foreach ($dirPath in @($AgentElevationDir, $TmpRoot)) {
        $acl = [System.IO.Directory]::GetAccessControl(
            $dirPath,
            [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
        )

        if (-not $acl.AreAccessRulesProtected) {
            throw "RUNNER_ERROR:Directory '$dirPath' does not have ACL inheritance disabled."
        }

        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($ExpectedOwnerSids -notcontains $ownerSid) {
            throw "RUNNER_ERROR:Directory '$dirPath' owner '$ownerSid' is not in allowed admin/SYSTEM set."
        }

        $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        if ($rules.Count -eq 0) {
            throw "RUNNER_ERROR:Directory '$dirPath' has zero access rules."
        }

        $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
        $requiredInherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $satisfiedSids = @{}

        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                throw "RUNNER_ERROR:Directory '$dirPath' contains non-Allow ACE ($($rule.AccessControlType))."
            }
            $sid = $rule.IdentityReference.Value
            if ($ExpectedAccessSids -notcontains $sid) {
                throw "RUNNER_ERROR:Directory '$dirPath' contains unauthorized SID '$sid'."
            }

            $isEffectiveOnSelf = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0)
            $noPropagate = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit) -ne 0)
            $hasFullInherit = (($rule.InheritanceFlags -band $requiredInherit) -eq $requiredInherit)
            $hasFullRights = (($rule.FileSystemRights -band $fullControl) -eq $fullControl)

            if ($isEffectiveOnSelf -and (-not $noPropagate) -and $hasFullInherit -and $hasFullRights) {
                $satisfiedSids[$sid] = $true
            }
        }

        foreach ($reqSid in $ExpectedAccessSids) {
            if (-not $satisfiedSids.ContainsKey($reqSid)) {
                throw "RUNNER_ERROR:Directory '$dirPath' is missing required inheritable FullControl ACE for SID '$reqSid'."
            }
        }
    }

    return $true
}

function Remove-DirectoryTreeNoFollow {
    # Best-effort recursive delete that NEVER traverses reparse points: junctions/symlinks
    # created by the elevated child inside its TEMP are unlinked, not followed
    # (Windows PowerShell 5.1 Remove-Item -Recurse can follow them).
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    $dir = New-Object System.IO.DirectoryInfo($Path)
    if (-not $dir.Exists -or ($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return
    }
    foreach ($entry in $dir.GetFileSystemInfos()) {
        try {
            $isLink = ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
            if ($entry -is [System.IO.DirectoryInfo] -and -not $isLink) {
                Remove-DirectoryTreeNoFollow -Path $entry.FullName
                continue
            }
            if (-not $isLink -and ($entry.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
                $entry.Attributes = $entry.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
            }
            $entry.Delete()
        } catch { }
    }
    try {
        if (($dir.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            $dir.Attributes = $dir.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
        $dir.Delete()
    } catch { }
}

function Invoke-SweepStaleRunnerTempDirs {
    [CmdletBinding()]
    param(
        [string]$TmpRoot = $script:ProductionTmpRoot,
        [int]$MaxAgeHours = $script:StaleRunAgeHours
    )

    if (-not [System.IO.Directory]::Exists($TmpRoot)) {
        return
    }

    $cutoff = [System.DateTime]::UtcNow.AddHours(-$MaxAgeHours)
    $rootInfo = New-Object System.IO.DirectoryInfo($TmpRoot)
    foreach ($subDir in $rootInfo.GetDirectories()) {
        if (($subDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            continue
        }
        if ($subDir.LastWriteTimeUtc -lt $cutoff) {
            # Best-effort sweep; active/locked entries are skipped
            Remove-DirectoryTreeNoFollow -Path $subDir.FullName
        }
    }
}

function New-IsolatedRunnerTempDir {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$TmpRoot = $script:ProductionTmpRoot
    )

    $runId = [System.Guid]::NewGuid().ToString('N')
    $runDir = [System.IO.Path]::Combine($TmpRoot, $runId)
    [System.IO.Directory]::CreateDirectory($runDir) | Out-Null

    $attrs = [System.IO.File]::GetAttributes($runDir)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "RUNNER_ERROR:Created run temp directory '$runDir' is unexpectedly a ReparsePoint."
    }

    return $runDir
}

function Set-LockedRunnerEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RunTempDir
    )

    $env:TEMP = $RunTempDir
    $env:TMP = $RunTempDir
    [System.Environment]::SetEnvironmentVariable('TEMP', $RunTempDir, [System.EnvironmentVariableTarget]::Process)
    [System.Environment]::SetEnvironmentVariable('TMP', $RunTempDir, [System.EnvironmentVariableTarget]::Process)

    $hklmPath = ''
    $hklmPathExt = ''
    $envKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $false)
    if ($null -ne $envKey) {
        try {
            $rawPath = $envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::None)
            if ($null -ne $rawPath) { $hklmPath = [string]$rawPath }
            $rawPathExt = $envKey.GetValue('PATHEXT', '', [Microsoft.Win32.RegistryValueOptions]::None)
            if ($null -ne $rawPathExt) { $hklmPathExt = [string]$rawPathExt }
        } finally {
            $envKey.Close()
        }
    }

    if ([string]::IsNullOrWhiteSpace($hklmPath)) {
        $sysRoot = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::Windows)
        $hklmPath = "$sysRoot\system32;$sysRoot;$sysRoot\System32\Wbem;$sysRoot\System32\WindowsPowerShell\v1.0\"
    }
    if ([string]::IsNullOrWhiteSpace($hklmPathExt)) {
        $hklmPathExt = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'
    }

    $progFiles = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::ProgramFiles)
    $sysDir = [System.Environment]::SystemDirectory
    $lockedPsModulePath = "$progFiles\WindowsPowerShell\Modules;$sysDir\WindowsPowerShell\v1.0\Modules"

    $env:PATH = $hklmPath
    $env:PATHEXT = $hklmPathExt
    $env:PSModulePath = $lockedPsModulePath
    [System.Environment]::SetEnvironmentVariable('PATH', $hklmPath, [System.EnvironmentVariableTarget]::Process)
    [System.Environment]::SetEnvironmentVariable('PATHEXT', $hklmPathExt, [System.EnvironmentVariableTarget]::Process)
    [System.Environment]::SetEnvironmentVariable('PSModulePath', $lockedPsModulePath, [System.EnvironmentVariableTarget]::Process)

    return [PSCustomObject]@{
        Temp         = $env:TEMP
        Tmp          = $env:TMP
        Path         = $env:PATH
        PathExt      = $env:PATHEXT
        PSModulePath = $env:PSModulePath
    }
}

function Write-RunnerLastErrorLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogPath,

        [string]$PipeName = '',
        [int]$CallerPid = 0,
        [string]$Phase = 'unknown',
        [string]$Message = ''
    )

    try {
        $ts = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $cleanMsg = ($Message -replace "[\r\n]+", ' ').Trim()
        $line = "[$ts] pid=$PID pipe=$PipeName callerPid=$CallerPid phase=$Phase error=$cleanMsg`r`n"
        [System.IO.File]::AppendAllText($LogPath, $line, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        # Never mask primary failure if forensic append fails
    }
}

function Read-VerifiedManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ManifestFile,

        [Parameter(Mandatory = $true)]
        [string]$ManifestSha256,

        [int]$MaxBytes = $script:MaxManifestBytes
    )

    if ($ManifestSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "RUNNER_ERROR:Invalid ManifestSha256 format."
    }

    Test-PathSegmentChainNoReparsePoint -Path $ManifestFile

    $rawBytes = $null
    $fs = [System.IO.File]::Open($ManifestFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($fs.Length -lt 1 -or $fs.Length -gt $MaxBytes) {
            throw "RUNNER_ERROR:Manifest length $($fs.Length) out of allowed bounds (1..$MaxBytes)."
        }
        $len = [int]$fs.Length
        $rawBytes = New-Object byte[] $len
        $offset = 0
        while ($offset -lt $len) {
            $read = $fs.Read($rawBytes, $offset, $len - $offset)
            if ($read -le 0) {
                throw 'RUNNER_ERROR:Unexpected EOF while reading manifest file.'
            }
            $offset += $read
        }
    } finally {
        $fs.Dispose()
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($rawBytes)
    } finally {
        $sha.Dispose()
    }
    $actualSha = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    if (-not $actualSha.Equals($ManifestSha256, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "SHA256_MISMATCH:Expected $($ManifestSha256.ToLowerInvariant()), actual $actualSha."
    }

    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $jsonText = $strictUtf8.GetString($rawBytes)
    if ($jsonText.Length -gt 0 -and $jsonText[0] -eq [char]0xFEFF) {
        $jsonText = $jsonText.Substring(1)
    }

    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = 16777216
    $parsed = $serializer.DeserializeObject($jsonText)

    if ($null -eq $parsed -or -not ($parsed -is [System.Collections.Generic.IDictionary[string, object]])) {
        throw 'RUNNER_ERROR:Manifest JSON root must be an object.'
    }

    if (-not $parsed.ContainsKey('script') -or $null -eq $parsed['script']) {
        throw 'RUNNER_ERROR:Manifest missing required "script" field.'
    }
    $scriptText = [string]$parsed['script']

    if (-not $parsed.ContainsKey('workDir') -or [string]::IsNullOrWhiteSpace([string]$parsed['workDir'])) {
        throw 'RUNNER_ERROR:Manifest missing required "workDir" field.'
    }
    $workDir = [string]$parsed['workDir']
    if (-not [System.IO.Directory]::Exists($workDir) -or -not (Test-Path -LiteralPath $workDir -PathType Container)) {
        throw "RUNNER_ERROR:Manifest workDir does not exist or is not a directory: '$workDir'."
    }

    $encoding = 'auto'
    if ($parsed.ContainsKey('encoding') -and -not [string]::IsNullOrWhiteSpace([string]$parsed['encoding'])) {
        $encoding = ([string]$parsed['encoding']).ToLowerInvariant()
    }
    if ($encoding -notin @('auto', 'utf8', 'oem', 'utf16')) {
        throw "RUNNER_ERROR:Unsupported manifest encoding '$encoding'."
    }

    $argList = New-Object System.Collections.Generic.List[string]
    if ($parsed.ContainsKey('args') -and $null -ne $parsed['args']) {
        foreach ($item in @($parsed['args'])) {
            if ($null -eq $item) {
                $argList.Add('')
            } else {
                $argList.Add([string]$item)
            }
        }
    }

    return [PSCustomObject]@{
        Script   = $scriptText
        Args     = [string[]]$argList.ToArray()
        WorkDir  = $workDir
        Encoding = $encoding
        Sha256   = $actualSha
    }
}

function Write-VerbatimScriptFile {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$ScriptText,

        [Parameter(Mandatory = $true)]
        [string]$DestPath
    )

    $textToWrite = $ScriptText
    if ($textToWrite.Length -gt 0 -and $textToWrite[0] -eq [char]0xFEFF) {
        $textToWrite = $textToWrite.Substring(1)
    }

    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($DestPath, $textToWrite, $utf8Bom)
    return $DestPath
}

function Initialize-RunnerNativeTypes {
    [CmdletBinding()]
    param(
        [string]$RunnerDir = $script:RunnerDir
    )

    if ('AgentElevation.RunnerNative' -as [type]) {
        return
    }

    if ([string]::IsNullOrWhiteSpace($RunnerDir)) {
        $RunnerDir = $PSScriptRoot
    }

    $csPath = [System.IO.Path]::Combine($RunnerDir, 'RunnerNative.cs')
    Test-PathSegmentChainNoReparsePoint -Path $csPath

    $csBytes = [System.IO.File]::ReadAllBytes($csPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($csBytes)
    } finally {
        $sha.Dispose()
    }
    $sha16 = (([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()).Substring(0, 16)
    $dllPath = [System.IO.Path]::Combine($RunnerDir, "AgentElevation.Runner.$sha16.dll")

    if ([System.IO.File]::Exists($dllPath)) {
        Test-PathSegmentChainNoReparsePoint -Path $dllPath
        try {
            $dllBytes = [System.IO.File]::ReadAllBytes($dllPath)
            $null = [System.Reflection.Assembly]::Load($dllBytes)
            if ('AgentElevation.RunnerNative' -as [type]) {
                return
            }
        } catch {
            # Fall back to compiling the verified RunnerNative.cs bytes below.
        }
    }

    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $offset = if ($csBytes.Length -ge 3 -and $csBytes[0] -eq 0xEF -and $csBytes[1] -eq 0xBB -and $csBytes[2] -eq 0xBF) { 3 } else { 0 }
    $csText = $strictUtf8.GetString($csBytes, $offset, $csBytes.Length - $offset)
    Add-Type -TypeDefinition $csText -Language CSharp -ReferencedAssemblies @('System.Core')
}

if ($MyInvocation.InvocationName -eq '.') {
    return
}

$ErrorActionPreference = 'Stop'

# 1. Pure mscorlib verification of C:\ProgramData\AgentElevation\tmp\ BEFORE Add-Type
try {
    Test-RunnerTmpDirectory | Out-Null
} catch {
    [Console]::Error.WriteLine("FATAL: tmp directory validation failed: $($_.Exception.Message)")
    exit 1204
}

$runTempDir = $null
$pipeClient = $null
$phase = 'init'

try {
    # 2. Sweep >24h subdirs (skipping reparse points, keeping last-error.log), isolate TEMP/TMP, lock HKLM PATH/PATHEXT/PSModulePath
    $phase = 'env_lockdown'
    Invoke-SweepStaleRunnerTempDirs -TmpRoot $script:ProductionTmpRoot -MaxAgeHours $script:StaleRunAgeHours
    $runTempDir = New-IsolatedRunnerTempDir -TmpRoot $script:ProductionTmpRoot
    Set-LockedRunnerEnvironment -RunTempDir $runTempDir | Out-Null

    # 3. Validate mandatory CLI parameters
    $phase = 'validate_args'
    if ([string]::IsNullOrWhiteSpace($PipeName) -or $PipeName -notmatch '^ag-elev-[0-9a-fA-F]{32}$') {
        throw "Invalid -PipeName '$PipeName'."
    }
    if ($CallerPid -le 0) {
        throw "Invalid -CallerPid '$CallerPid'."
    }
    if ($CallerStart -le 0) {
        throw "Invalid -CallerStart '$CallerStart'."
    }
    if ([string]::IsNullOrWhiteSpace($ManifestFile) -or $ManifestFile -notmatch '^[A-Za-z]:\\' -or -not [System.IO.Path]::IsPathRooted($ManifestFile) -or $ManifestFile.StartsWith('\\')) {
        throw "Invalid -ManifestFile '$ManifestFile'."
    }
    if ([string]::IsNullOrWhiteSpace($ManifestSha256) -or $ManifestSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid -ManifestSha256 '$ManifestSha256'."
    }

    # 4. Compile/load inline C# types AFTER TEMP/TMP and PATH lockdown
    $phase = 'add_type'
    Initialize-RunnerNativeTypes

    # 5. Connect to Medium-IL Named Pipe server and authenticate PID + CreationTime
    $phase = 'pipe_connect'
    $pipeClient = New-Object System.IO.Pipes.NamedPipeClientStream(
        '.',
        $PipeName,
        [System.IO.Pipes.PipeDirection]::Out,
        [System.IO.Pipes.PipeOptions]::None,
        [System.Security.Principal.TokenImpersonationLevel]::Anonymous
    )
    $pipeClient.Connect(5000)
    [AgentElevation.RunnerNative]::VerifyPipeServerIdentity($pipeClient.SafePipeHandle, $CallerPid, $CallerStart)

    # 6. Single-read manifest SHA-256 verification and JSON validation
    $phase = 'manifest'
    $manifest = Read-VerifiedManifest -ManifestFile $ManifestFile -ManifestSha256 $ManifestSha256 -MaxBytes $script:MaxManifestBytes

    # 7. Write verified script verbatim with UTF-8 BOM and zero injected prelude
    $phase = 'write_script'
    $scriptPath = [System.IO.Path]::Combine($runTempDir, 'script.ps1')
    Write-VerbatimScriptFile -ScriptText $manifest.Script -DestPath $scriptPath | Out-Null

    # 8. Execute child PS 5.1 in Job Object (no KILL_ON_JOB_CLOSE) with live stream pump
    $phase = 'execute'
    $childExe = [System.IO.Path]::Combine([System.Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    $escapedScriptPath = [AgentElevation.RunnerNative]::QuoteCommandLineArg($scriptPath)
    $escapedArgs = [AgentElevation.RunnerNative]::BuildCommandLineArgs($manifest.Args)
    $childArgLine = "-NoProfile -ExecutionPolicy Bypass -OutputFormat Text -File $escapedScriptPath"
    if (-not [string]::IsNullOrEmpty($escapedArgs)) {
        $childArgLine = "$childArgLine $escapedArgs"
    }

    $exitCode = [AgentElevation.JobProcessRunner]::Run(
        $pipeClient,
        $childExe,
        $childArgLine,
        $manifest.WorkDir,
        $manifest.Encoding
    )

    exit $exitCode
} catch {
    $errMsg = $_.Exception.Message
    Write-RunnerLastErrorLog -LogPath $script:ProductionLastErrorLog -PipeName $PipeName -CallerPid $CallerPid -Phase $phase -Message $errMsg

    if ($null -ne $pipeClient -and $pipeClient.IsConnected) {
        try {
            $wireMsg = if ($errMsg -match '^(SHA256_MISMATCH|RUNNER_ERROR):') {
                $errMsg
            } else {
                "RUNNER_ERROR:$errMsg"
            }
            [AgentElevation.RunnerNative]::WriteErrorFrame($pipeClient, $wireMsg)
        } catch {
            # Ignore pipe write errors during fatal abort
        }
    }

    if ($errMsg -match '^SHA256_MISMATCH:') {
        exit 1205
    } elseif ($phase -eq 'validate_args') {
        exit 1206
    } else {
        exit 1204
    }
} finally {
    if ($null -ne $pipeClient) {
        try { $pipeClient.Dispose() } catch { }
    }
    if ($null -ne $runTempDir) {
        Remove-DirectoryTreeNoFollow -Path $runTempDir
    }
}
