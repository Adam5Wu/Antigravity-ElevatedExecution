<#
.SYNOPSIS
Shared process, junction, ACL, Node launch, and helper cache utilities for security and modal tests.
#>
Set-StrictMode -Version Latest

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:Utf8Bom = New-Object System.Text.UTF8Encoding($true)

function New-SecurityTestContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [string]$AgyNodePath = '',
        [string]$CacheDir = '',
        [string]$TempPrefix = 'ae-sec-',
        [switch]$UseFixedTemp
    )

    if ([string]::IsNullOrWhiteSpace($AgyNodePath) -or -not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
        if (Get-Command Resolve-AgyNodeCommand -ErrorAction SilentlyContinue) {
            $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
            if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) {
                $AgyNodePath = $resolvedNode
            }
        }
    }

    $baseTempDir = if ($UseFixedTemp -and -not [string]::IsNullOrWhiteSpace($env:AGY_TEST_FIXED_TEMP_DIR)) {
        $env:AGY_TEST_FIXED_TEMP_DIR
    } else {
        $env:TEMP
    }
    $tempRootRaw = Join-Path $baseTempDir ($TempPrefix + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempRootRaw -Force | Out-Null
    $tempRoot = (Resolve-Path -LiteralPath $tempRootRaw).Path

    $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $adminSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $tempTrustedSids = @($currentUserSid) + $adminSids
    $effectiveCacheDir = if (-not [string]::IsNullOrWhiteSpace($CacheDir)) { $CacheDir } else { $env:AE_TEST_CACHE_DIR }

    return [pscustomobject]@{
        RepoRoot           = $RepoRoot
        AgyNodePath        = $AgyNodePath
        EffectiveCacheDir  = $effectiveCacheDir
        RunnerPath         = (Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1')
        RunnerCsPath       = (Join-Path $RepoRoot 'runner\RunnerNative.cs')
        HelperPath         = (Join-Path $RepoRoot 'sidecars\broker\broker_helper.ps1')
        HelperCsDir        = (Join-Path $RepoRoot 'sidecars\broker\helper')
        InstallerPath      = (Join-Path $RepoRoot 'Install-ElevationRunner.ps1')
        TempRoot           = $tempRoot
        BgChildren         = (New-Object 'System.Collections.Generic.List[object]')
        JunctionsToCleanup = (New-Object 'System.Collections.Generic.List[string]')
        ProtectedDirs      = (New-Object 'System.Collections.Generic.List[string]')
        CurrentUserSid     = $currentUserSid
        AdminSids          = $adminSids
        TempTrustedSids    = $tempTrustedSids
        ExpectedPipeSddl   = 'D:P(D;;0x1f019f;;;NU)(A;;0x100000;;;OW)(A;;0x1f019f;;;SY)(A;;0x12019b;;;BA)'
        NodeLaunchSpec     = $null
        SharedHelperExe    = $null
        SharedHelperCache  = $null
    }
}

function Get-NodeLaunchSpec {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    if ($null -eq $Context.NodeLaunchSpec) {
        $nodePath = $Context.AgyNodePath
        if ([string]::IsNullOrWhiteSpace($nodePath)) {
            throw 'Node executable / agy-node.cmd path is empty'
        }
        $ext = [System.IO.Path]::GetExtension($nodePath).ToLowerInvariant()
        $spec = [pscustomobject]@{ FilePath = $nodePath; Env = @{} }
        if ($ext -in @('.cmd', '.bat') -and [System.IO.File]::Exists($nodePath)) {
            $cmdText = [System.IO.File]::ReadAllText($nodePath)
            $envMap = @{}
            foreach ($m in [regex]::Matches($cmdText, '(?im)^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)=([^\r\n]*)')) {
                $envMap[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
            }
            $exeMatch = [regex]::Match($cmdText, '(?im)^\s*(?:"([^"]+\.exe)"|([^\s"]+\.exe))\s+%\*')
            if ($exeMatch.Success) {
                $candidate = if ($exeMatch.Groups[1].Success) { $exeMatch.Groups[1].Value } else { $exeMatch.Groups[2].Value }
                if ([System.IO.File]::Exists($candidate)) {
                    $spec = [pscustomobject]@{ FilePath = $candidate; Env = $envMap }
                }
            }
        }
        $Context.NodeLaunchSpec = $spec
    }
    return $Context.NodeLaunchSpec
}

function Invoke-NodeScript {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [int]$TimeoutMs = 20000
    )

    $nl = Get-NodeLaunchSpec -Context $Context
    return Invoke-Child -FilePath $nl.FilePath -ArgumentList $ArgumentList -Env $nl.Env -TimeoutMs $TimeoutMs
}

function Start-BgChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$RawArguments,
        [string]$PsFile,
        [string]$PsText,
        [string[]]$PsArgs = @(),
        [switch]$Sta,
        [hashtable]$Env,
        [string]$WorkingDirectory,
        [int]$TimeoutMs = 45000
    )

    $hasRaw = $PSBoundParameters.ContainsKey('RawArguments')
    $tempScript = $null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    if ($FilePath) {
        $psi.FileName = $FilePath
        $psi.Arguments = if ($hasRaw) { $RawArguments } else { Join-ArgLine $ArgumentList }
    }
    else {
        if ($PsText) {
            $tempScript = Join-Path ([System.IO.Path]::GetTempPath()) ('ae-bgchild-' + [Guid]::NewGuid().ToString('N') + '.ps1')
            [System.IO.File]::WriteAllText($tempScript, $PsText, $script:Utf8Bom)
            $PsFile = $tempScript
        }
        $psi.FileName = 'powershell.exe'
        $pre = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass')
        if ($Sta) { $pre += '-Sta' }
        $psi.Arguments = Join-ArgLine (@($pre) + @('-File', $PsFile) + @($PsArgs))
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    if ($Env) {
        foreach ($k in $Env.Keys) {
            if ($null -eq $Env[$k]) { $psi.EnvironmentVariables.Remove($k) }
            else { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
        }
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    $handle = [pscustomobject]@{
        Psi        = $psi
        Process    = $p
        OutTask    = $p.StandardOutput.ReadToEndAsync()
        ErrTask    = $p.StandardError.ReadToEndAsync()
        Stopwatch  = [System.Diagnostics.Stopwatch]::StartNew()
        TimeoutMs  = $TimeoutMs
        TempScript = $tempScript
        Collected  = $false
    }
    $Context.BgChildren.Add($handle) | Out-Null
    return $handle
}

function Wait-BgChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Handle
    )

    if ($Handle.Collected) { throw 'BgChild handle already collected' }
    $Handle.Collected = $true
    $null = $Context.BgChildren.Remove($Handle)
    $p = $Handle.Process
    try {
        $remaining = [Math]::Max(100, $Handle.TimeoutMs - [int]$Handle.Stopwatch.ElapsedMilliseconds)
        if (-not $p.WaitForExit($remaining)) {
            $null = & taskkill.exe /F /T /PID $p.Id 2>&1
            try { $p.Kill() } catch {}
            $null = $p.WaitForExit(5000)
            $partial = if ($Handle.OutTask.Wait(2000)) { $Handle.OutTask.Result } else { '' }
            throw ("Background child timed out after {0} ms: {1} {2}`nstdout: {3}" -f $Handle.TimeoutMs, $Handle.Psi.FileName, $Handle.Psi.Arguments, $partial)
        }
        $p.WaitForExit()
        $Handle.Stopwatch.Stop()
        return [pscustomobject]@{
            ExitCode  = $p.ExitCode
            Stdout    = $Handle.OutTask.Result
            Stderr    = $Handle.ErrTask.Result
            ElapsedMs = $Handle.Stopwatch.ElapsedMilliseconds
        }
    }
    finally {
        try { $p.Dispose() } catch {}
        if ($Handle.TempScript) { Remove-Item -LiteralPath $Handle.TempScript -Force -ErrorAction SilentlyContinue }
    }
}

function New-TestJunction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$LinkPath,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )

    $r = Invoke-Child -FilePath 'cmd.exe' -ArgumentList @('/c', 'mklink', '/J', $LinkPath, $TargetPath) -TimeoutMs 10000
    if ($r.ExitCode -ne 0) { throw "mklink /J failed: $($r.Stdout) $($r.Stderr)" }
    $Context.JunctionsToCleanup.Add($LinkPath) | Out-Null
}

function Remove-TestJunction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$LinkPath
    )

    [System.IO.Directory]::Delete($LinkPath, $false)
    $null = $Context.JunctionsToCleanup.Remove($LinkPath)
}

function Set-ProtectedAcl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][array]$Rules,
        [bool]$IsFile = $false
    )

    $acl = if ($IsFile) {
        [System.IO.File]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
    } else {
        [System.IO.Directory]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
    }
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        $null = $acl.RemoveAccessRule($existing)
    }
    foreach ($ar in $Rules) { $acl.AddAccessRule($ar) }
    if ($IsFile) {
        [System.IO.File]::SetAccessControl($Path, $acl)
    } else {
        $Context.ProtectedDirs.Add($Path) | Out-Null
        [System.IO.Directory]::SetAccessControl($Path, $acl)
    }
}

function Import-BrokerHelperIfMissing {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    if (-not (Get-Command 'Get-BrokerHelperSourceHash' -ErrorAction SilentlyContinue) -or
        -not (Get-Command 'Build-BrokerHelperCache' -ErrorAction SilentlyContinue)) {
        . $Context.HelperPath
    }
}

function Get-SharedHelperExe {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    . Import-BrokerHelperIfMissing -Context $Context
    if ($Context.SharedHelperExe -and (Test-Path -LiteralPath $Context.SharedHelperExe -PathType Leaf)) {
        return $Context.SharedHelperExe
    }
    $sha16 = (Get-BrokerHelperSourceHash -HelperDir $Context.HelperCsDir).Sha16
    if (-not [string]::IsNullOrWhiteSpace($Context.EffectiveCacheDir)) {
        $preExe = Join-Path $Context.EffectiveCacheDir "AgentElevation.Helper.$sha16.exe"
        if (Test-Path -LiteralPath $preExe -PathType Leaf) {
            $Context.SharedHelperExe = $preExe
            return $Context.SharedHelperExe
        }
    }
    . $Context.InstallerPath
    $sidMe = New-Object System.Security.Principal.SecurityIdentifier($Context.CurrentUserSid)
    $fallbackDir = Join-Path $Context.TempRoot 'shared_exe_bin'
    Install-HardenedDirectory -Path $fallbackDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
    $Context.SharedHelperExe = (Install-HelperExecutable -HelperDir $Context.HelperCsDir -DestDir $fallbackDir -OwnerSid $sidMe -AllowedOwnerSids @($Context.CurrentUserSid) -ExtraTrustedWriteSids @($Context.CurrentUserSid)).ExePath
    return $Context.SharedHelperExe
}

function Get-SharedHelperCacheDir {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    . Import-BrokerHelperIfMissing -Context $Context
    if ($Context.SharedHelperCache -and (Test-Path -LiteralPath $Context.SharedHelperCache -PathType Container)) {
        return $Context.SharedHelperCache
    }
    $sha16 = (Get-BrokerHelperSourceHash -HelperDir $Context.HelperCsDir).Sha16
    if (-not [string]::IsNullOrWhiteSpace($Context.EffectiveCacheDir)) {
        $preDll = Join-Path $Context.EffectiveCacheDir "AgentElevation.Helper.$sha16.dll"
        if (Test-Path -LiteralPath $preDll -PathType Leaf) {
            $Context.SharedHelperCache = $Context.EffectiveCacheDir
            return $Context.SharedHelperCache
        }
    }
    $localCache = Join-Path $Context.TempRoot 'shared_helper_bin'
    $null = Build-BrokerHelperCache -CacheDir $localCache -HelperDir $Context.HelperCsDir
    $Context.SharedHelperCache = $localCache
    return $Context.SharedHelperCache
}

function Clear-SecurityTestContext {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    foreach ($bg in $Context.BgChildren.ToArray()) {
        try {
            if (-not $bg.Collected -and $null -ne $bg.Process -and -not $bg.Process.HasExited) {
                $null = & taskkill.exe /F /T /PID $bg.Process.Id 2>&1
            }
        } catch {}
        try { if ($null -ne $bg.Process) { $bg.Process.Dispose() } } catch {}
        if ($bg.TempScript) { Remove-Item -LiteralPath $bg.TempScript -Force -ErrorAction SilentlyContinue }
    }
    foreach ($j in $Context.JunctionsToCleanup) {
        if (Test-Path -LiteralPath $j) { try { [System.IO.Directory]::Delete($j, $false) } catch {} }
    }
    foreach ($pd in $Context.ProtectedDirs) {
        if (Test-Path -LiteralPath $pd) {
            try {
                $dAcl = [System.IO.Directory]::GetAccessControl($pd, [System.Security.AccessControl.AccessControlSections]::Access)
                $dAcl.SetAccessRuleProtection($false, $false)
                $dAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($Context.CurrentUserSid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
                [System.IO.Directory]::SetAccessControl($pd, $dAcl)
            } catch {}
        }
    }
    if ($Context.TempRoot -and (Test-Path -LiteralPath $Context.TempRoot)) {
        if (Get-Command Remove-DirectoryTreeNoFollow -ErrorAction SilentlyContinue) {
            Remove-DirectoryTreeNoFollow -Path $Context.TempRoot
        }
        Remove-Item -LiteralPath $Context.TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Export-ModuleMember -Function @(
    'New-SecurityTestContext',
    'Get-NodeLaunchSpec',
    'Invoke-NodeScript',
    'Start-BgChild',
    'Wait-BgChild',
    'New-TestJunction',
    'Remove-TestJunction',
    'Set-ProtectedAcl',
    'Get-SharedHelperExe',
    'Get-SharedHelperCacheDir',
    'Clear-SecurityTestContext'
)
