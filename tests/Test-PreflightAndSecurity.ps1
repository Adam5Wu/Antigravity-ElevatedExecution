<#
.SYNOPSIS
Area 6 (part 1): Win32 pre-flight probing, raw-SID ACL security, hardened pipe SDDL,
helper DLL cache build/race, tightened --preflight-only negative verdict checks, and SLAs.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = '',
    [switch]$SkipSla,
    [switch]$OnlySla,
    [switch]$CiOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-preflight-'
$tempRoot = $ctx.TempRoot
$runnerPath = $ctx.RunnerPath
$runnerCsPath = $ctx.RunnerCsPath
$helperPath = $ctx.HelperPath
$helperCsDir = $ctx.HelperCsDir
$currentUserSid = $ctx.CurrentUserSid
$adminSids = $ctx.AdminSids
$tempTrustedSids = $ctx.TempTrustedSids
$expectedPipeSddl = $ctx.ExpectedPipeSddl

if (-not $OnlySla) {
    if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir) -and (Test-Path -LiteralPath $ctx.EffectiveCacheDir -PathType Container)) {
        $runnerSha16 = (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerCsPath))).Substring(0, 16)
        $runnerCachedDll = Join-Path $ctx.EffectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
        if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
            try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
        }
    }
    . $runnerPath
    Initialize-RunnerNativeTypes
}
. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    $script:BgA6T207 = $null
    $script:BgA6T209AppDom = $null

    function Start-BgA6T207 {
        if ($null -ne $script:BgA6T207) { return }
        $cacheDir = Join-Path $tempRoot 'helper_cache'
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        $staleHelperDll = Join-Path $cacheDir 'AgentElevation.Helper.0000000000000000.dll'
        [System.IO.File]::WriteAllBytes($staleHelperDll, [byte[]](0x4D, 0x5A))
        $raceDir = Join-Path $tempRoot 'race_cache'
        $bHandle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $cacheDir) -TimeoutMs 30000
        $r1Handle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $r2Handle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $script:BgA6T207 = [pscustomobject]@{
            CacheDir       = $cacheDir
            StaleHelperDll = $staleHelperDll
            RaceDir        = $raceDir
            BuildHandle    = $bHandle
            RaceHandles    = @(
                @{ Label = 'r1'; Handle = $r1Handle },
                @{ Label = 'r2'; Handle = $r2Handle }
            )
        }
    }

    function Start-BgA6T209AppDom {
        if ($null -ne $script:BgA6T209AppDom) { return }
        $pfExe = Get-SharedHelperExe -Context $ctx
        $adDir = Join-Path $tempRoot 'appdom_chk'
        New-Item -ItemType Directory -Path $adDir -Force | Out-Null
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Set-ProtectedAcl -Context $ctx -Path $adDir -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $adRun = Join-Path $adDir 'Invoke-ElevatedRunner.ps1'
        $adCs = Join-Path $adDir 'RunnerNative.cs'
        $adMf = Join-Path $adDir 'runner.json'
        [System.IO.File]::WriteAllText($adRun, "# runner v2`r`n", $Utf8Bom)
        [System.IO.File]::WriteAllText($adCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
        $adRs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($adRun))
        $adCss = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($adCs))
        [System.IO.File]::WriteAllText($adMf, "{`"protocol`":2,`"runnerSha256`":`"$adRs`",`"nativeSha256`":`"$adCss`"}", $Utf8NoBom)
        $appDomPs = @"
`$asm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes('$($pfExe -replace "'", "''")'))
`$pfType = `$asm.GetType('AgentElevation.PreflightNative', `$true)
`$r = `$pfType.GetMethod('Check', [type[]]@([string])).Invoke(`$null, @('$($adRun -replace "'", "''")'))
`$loaded = @([AppDomain]::CurrentDomain.GetAssemblies() | ForEach-Object { `$_.GetName().Name })
Write-Output ('OK=' + `$r.Ok + '|CODE=' + `$r.Code + '|WEBEXT=' + (`$loaded -contains 'System.Web.Extensions'))
"@
        $script:BgA6T209AppDom = Start-BgChild -Context $ctx -PsText $appDomPs -TimeoutMs 25000
    }

    if (-not $OnlySla) {
        Start-BgA6T207
        Start-BgA6T209AppDom

        Invoke-TestCase -Id 'A6-T1-01' -Name 'Real PreflightNative.ProbeSessionState (Session, WinSta0, WTS, OpenInputDesktop)' -Body {
            $st = [AgentElevation.PreflightNative]::ProbeSessionState()
            if ($CiOnly -and ($st.SessionId -eq 0 -or $st.WinSta -cne 'WinSta0' -or -not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default')) {
                Skip-TestCase "Skipped in -CiOnly on non-interactive runner (Session=$($st.SessionId) WinSta=$($st.WinSta) InputDesk=$($st.InputDesktopName))"
            }
            if ($st.SessionId -eq 0) { throw 'Unexpected SessionId=0' }
            if ($st.WinSta -cne 'WinSta0') { throw "Expected WinSta0, got $($st.WinSta)" }
            if (-not $st.ConnectOk -or $st.ConnectState -ne 0) { throw "Expected WTSActive(0), got ok=$($st.ConnectOk) state=$($st.ConnectState)" }
            if (-not $st.InfoExOk -or $st.InfoExBytes -lt 20 -or $st.Level -ne 1 -or $st.SessionFlags -ne 1) {
                throw "Expected WTSSessionInfoEx unlocked, got ok=$($st.InfoExOk) bytes=$($st.InfoExBytes) lvl=$($st.Level) flags=$($st.SessionFlags)"
            }
            if (-not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default') {
                throw "Expected InputDesktop=Default, got ok=$($st.InputDesktopOk) name=$($st.InputDesktopName) err=$($st.InputDesktopError)"
            }
            if ($st.ThreadDesktop -ne 'Default' -and $st.ThreadDesktop -notlike 'exebox-*') {
                throw "Unexpected ThreadDesktop: $($st.ThreadDesktop)"
            }
            "Session=$($st.SessionId) WinSta=$($st.WinSta) ThreadDesk=$($st.ThreadDesktop) InputDesk=$($st.InputDesktopName) WTSFlags=$($st.SessionFlags)"
        }

        Invoke-TestCase -Id 'A6-T1-02' -Name 'Real Evaluate-PreflightState accepts valid WinSta0\Default unlocked state' -Body {
            $res = Evaluate-PreflightState -SessionId 1 -WinSta 'WinSta0' -ThreadDesktop 'Default' `
                -ConnectOk $true -ConnectState 0 -InfoExOk $true -InfoExBytes 232 -Level 1 -SessionFlags 1 `
                -InputDesktopOk $true -InputDesktopName 'Default' -InputDesktopError 0
            if (-not $res.ok -or $res.exitCode -ne 0 -or $res.code -ne 'OK') {
                throw "Expected OK/0, got $($res | ConvertTo-Json -Compress)"
            }
            'Real Evaluate-PreflightState accepted valid WinSta0\Default unlocked state'
        }

        Invoke-TestCase -Id 'A6-T1-03' -Name 'Real Test-RunnerPathSecurity & Test-RunnerTmpDirectory on raw-SID hardened dirs (S-1-3-0 InheritOnly & S-1-15-2-2)' -Body {
            $simPf = Join-Path $tempRoot 'SimProgramFiles'
            $appDir = Join-Path $simPf 'AgentElevation'
            $runnerLeaf = Join-Path $appDir 'Invoke-ElevatedRunner.ps1'
            $csLeaf = Join-Path $appDir 'RunnerNative.cs'
            $mfLeaf = Join-Path $appDir 'runner.json'
            New-Item -ItemType Directory -Path $appDir -Force | Out-Null
            [System.IO.File]::WriteAllText($runnerLeaf, "# dummy`r`n", $Utf8Bom)
            [System.IO.File]::WriteAllText($csLeaf, "namespace AgentElevation {}`r`n", $Utf8Bom)
            $rSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerLeaf))
            $cSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($csLeaf))
            [System.IO.File]::WriteAllText($mfLeaf, (@{ protocol = 2; runnerSha256 = $rSha; nativeSha256 = $cSha } | ConvertTo-Json -Compress), $Utf8NoBom)

            $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
            $sidSys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $sidAdm = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $sidCreator = New-Object System.Security.Principal.SecurityIdentifier('S-1-3-0')
            $sidUnmapped = New-Object System.Security.Principal.SecurityIdentifier('S-1-15-2-2')

            Set-ProtectedAcl -Context $ctx -Path $simPf -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidCreator, 'FullControl', 'ContainerInherit,ObjectInherit', 'InheritOnly', 'Allow'))
            )
            $hardRules = @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUnmapped, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            Set-ProtectedAcl -Context $ctx -Path $appDir -Rules $hardRules
            $leafRules = @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'None', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'None', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'None', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'None', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUnmapped, 'ReadAndExecute', 'None', 'None', 'Allow'))
            )
            foreach ($lf in @($runnerLeaf, $csLeaf, $mfLeaf)) { Set-ProtectedAcl -Context $ctx -Path $lf -IsFile $true -Rules $leafRules }

            $secRes = Test-RunnerPathSecurity -RunnerPath $runnerLeaf -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids -ProgramFilesDirs @($simPf)
            if (-not $secRes.ok) { throw "Test-RunnerPathSecurity rejected valid hardened tree: $($secRes | ConvertTo-Json -Compress)" }

            $aeDir = Join-Path $tempRoot 'tmp_ae_dir'
            $aeTmp = Join-Path $aeDir 'tmp'
            New-Item -ItemType Directory -Path $aeTmp -Force | Out-Null
            $tmpRules = @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdm, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            Set-ProtectedAcl -Context $ctx -Path $aeDir -Rules $tmpRules
            Set-ProtectedAcl -Context $ctx -Path $aeTmp -Rules $tmpRules
            if (-not (Test-RunnerTmpDirectory -TmpRoot $aeTmp -AgentElevationDir $aeDir -ExpectedOwnerSids @($currentUserSid, 'S-1-5-18', 'S-1-5-32-544') -ExpectedAccessSids @($currentUserSid, 'S-1-5-18', 'S-1-5-32-544'))) {
                throw 'Test-RunnerTmpDirectory returned false'
            }
            'Verified real Test-RunnerPathSecurity (S-1-3-0 InheritOnly + S-1-15-2-2) and Test-RunnerTmpDirectory'
        }

        Invoke-TestCase -Id 'A6-T1-04' -Name 'Real PipeSecurityFactory.CreateHardenedPipeSecurity SDDL exactness and NamedPipeServerStream (inBuffer=65536)' -Body {
            $ps = [AgentElevation.PipeSecurityFactory]::CreateHardenedPipeSecurity()
            $sddl = $ps.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
            if ($sddl -cne $expectedPipeSddl) { throw "SDDL mismatch: expected=$expectedPipeSddl actual=$sddl" }

            $pipeName = 'ag-elev-' + ([Guid]::NewGuid().ToString('N'))
            $server = New-Object System.IO.Pipes.NamedPipeServerStream(
                $pipeName, [System.IO.Pipes.PipeDirection]::In, 1,
                [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous,
                65536, 0, $ps
            )
            try { if (-not $server) { throw 'Failed to create NamedPipeServerStream' } }
            finally { $server.Dispose() }
            "Exact SDDL verified and NamedPipeServerStream($pipeName) created via PipeSecurityFactory.CreateHardenedPipeSecurity"
        }

        Invoke-TestCase -Id 'A6-T2-01' -Name 'Real Evaluate-PreflightState negative BVA (Session 0, exebox-*, Disconnected, Locked, UNKNOWN, AccessDenied)' -Body {
            $negatives = @(
                @{ Label = 'Session0'; Args = @{ SessionId = 0; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'ServiceWinSta'; Args = @{ SessionId = 1; WinSta = 'Service-0x0-3e7$'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'ExeboxDesktop'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'exebox-6ZXR4U'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'WTSDisconnected'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 4; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'SessionLocked'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 0; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'SessionFlagsUnknown'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = -1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'ShortInfoExBytes'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 16; Level = 1; SessionFlags = 1; InputDesktopOk = $true; InputDesktopName = 'Default'; InputDesktopError = 0 } },
                @{ Label = 'WinlogonAccessDenied'; Args = @{ SessionId = 1; WinSta = 'WinSta0'; ThreadDesktop = 'Default'; ConnectOk = $true; ConnectState = 0; InfoExOk = $true; InfoExBytes = 232; Level = 1; SessionFlags = 1; InputDesktopOk = $false; InputDesktopName = $null; InputDesktopError = 5 } }
            )
            foreach ($n in $negatives) {
                $p = $n.Args
                $r = Evaluate-PreflightState @p
                if ($r.ok -or $r.exitCode -ne 1202 -or $r.code -ne 'E_SESSION_NOT_INTERACTIVE') {
                    throw "Negative case $($n.Label) not rejected as 1202: $($r | ConvertTo-Json -Compress)"
                }
            }
            "All $($negatives.Count) negative pre-flight states failed closed with 1202"
        }

        Invoke-TestCase -Id 'A6-T2-02' -Name 'Real Test-RunnerPathSecurity rejects inherited ACLs on immediate parent directory' -Body {
            $inhDir = Join-Path $tempRoot 'inherited_dir'
            New-Item -ItemType Directory -Path $inhDir -Force | Out-Null
            $leaf = Join-Path $inhDir 'runner.ps1'
            [System.IO.File]::WriteAllText($leaf, "# 1`r`n", $Utf8Bom)
            $acl = [System.IO.Directory]::GetAccessControl($inhDir, [System.Security.AccessControl.AccessControlSections]::Access)
            $acl.SetAccessRuleProtection($false, $true)
            [System.IO.Directory]::SetAccessControl($inhDir, $acl)

            $res = Test-RunnerPathSecurity -RunnerPath $leaf -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($res.ok -or $res.exitCode -ne 1204 -or $res.detail -notmatch 'ACL inheritance must be disabled') {
                throw "Expected inheritance rejection, got: $($res | ConvertTo-Json -Compress)"
            }
            'Real Test-RunnerPathSecurity rejected inherited parent ACL'
        }

        Invoke-TestCase -Id 'A6-T2-03' -Name 'Real Test-RunnerPathSecurity rejects non-admin write ACE, non-InheritOnly S-1-3-0, Deny ACE, and :Zone.Identifier' -Body {
            $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
            $sidSys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $sidCreator = New-Object System.Security.Principal.SecurityIdentifier('S-1-3-0')

            $d1 = Join-Path $tempRoot 'bad_write_ace'
            New-Item -ItemType Directory -Path $d1 -Force | Out-Null
            $f1 = Join-Path $d1 'r.ps1'
            [System.IO.File]::WriteAllText($f1, "# 1`r`n", $Utf8Bom)
            Set-ProtectedAcl -Context $ctx -Path $d1 -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidSys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            $r1 = Test-RunnerPathSecurity -RunnerPath $f1 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($r1.ok -or $r1.detail -notmatch 'Non-admin write/ACL ACE') { throw "Failed to reject Users Modify ACE: $($r1 | ConvertTo-Json -Compress)" }

            $d2 = Join-Path $tempRoot 'bad_creator_owner'
            New-Item -ItemType Directory -Path $d2 -Force | Out-Null
            $f2 = Join-Path $d2 'r.ps1'
            [System.IO.File]::WriteAllText($f2, "# 1`r`n", $Utf8Bom)
            Set-ProtectedAcl -Context $ctx -Path $d2 -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidCreator, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            $r2 = Test-RunnerPathSecurity -RunnerPath $f2 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($r2.ok -or $r2.detail -notmatch 'Non-admin write/ACL ACE') { throw "Failed to reject non-InheritOnly S-1-3-0 ACE: $($r2 | ConvertTo-Json -Compress)" }

            $d3 = Join-Path $tempRoot 'bad_deny_ace'
            New-Item -ItemType Directory -Path $d3 -Force | Out-Null
            $f3 = Join-Path $d3 'r.ps1'
            [System.IO.File]::WriteAllText($f3, "# 1`r`n", $Utf8Bom)
            Set-ProtectedAcl -Context $ctx -Path $d3 -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')),
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'WriteData', 'ContainerInherit,ObjectInherit', 'None', 'Deny'))
            )
            $r3 = Test-RunnerPathSecurity -RunnerPath $f3 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($r3.ok -or $r3.detail -notmatch 'Disallowed Deny ACE') { throw "Failed to reject Deny ACE: $($r3 | ConvertTo-Json -Compress)" }

            $d4 = Join-Path $tempRoot 'bad_zone_ads'
            New-Item -ItemType Directory -Path $d4 -Force | Out-Null
            $f4 = Join-Path $d4 'r.ps1'
            [System.IO.File]::WriteAllText($f4, "# 1`r`n", $Utf8Bom)
            Set-ProtectedAcl -Context $ctx -Path $d4 -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            Set-Content -LiteralPath $f4 -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
            $r4 = Test-RunnerPathSecurity -RunnerPath $f4 -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($r4.ok -or $r4.detail -notmatch 'Zone\.Identifier') { throw "Failed to reject Zone.Identifier ADS: $($r4 | ConvertTo-Json -Compress)" }

            'Rejected Users Modify, non-InheritOnly S-1-3-0, Deny ACE, and :Zone.Identifier ADS'
        }

        Invoke-TestCase -Id 'A6-T2-04' -Name 'Real Test-RunnerPathSecurity rejects untrusted owner SID (non-admin vs SYSTEM/Admins/TrustedInstaller)' -Body {
            $isAdminRole = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if ($adminSids -contains $currentUserSid -or $isAdminRole) { Skip-TestCase 'Running elevated as SYSTEM/Administrator' }
            $dir = Join-Path $tempRoot 'untrusted_owner'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $leaf = Join-Path $dir 'r.ps1'
            [System.IO.File]::WriteAllText($leaf, "# 1`r`n", $Utf8Bom)
            $res = Test-RunnerPathSecurity -RunnerPath $leaf -TrustedWriteSids $tempTrustedSids
            if ($res.ok -or $res.exitCode -ne 1204 -or $res.detail -notmatch 'Untrusted owner SID') {
                throw "Expected untrusted owner rejection, got: $($res | ConvertTo-Json -Compress)"
            }
            "Rejected untrusted owner SID ($($res.detail))"
        }

        Invoke-TestCase -Id 'A6-T2-05' -Name 'Real Test-RunnerPathSecurity & Test-PathSegmentChainNoReparsePoint reject intermediate parent junction' -Body {
            $targetParent = Join-Path $tempRoot 'target_parent'
            $subInTarget = Join-Path $targetParent 'sub'
            New-Item -ItemType Directory -Path $subInTarget -Force | Out-Null
            $leafTarget = Join-Path $subInTarget 'Invoke-ElevatedRunner.ps1'
            [System.IO.File]::WriteAllText($leafTarget, "# 1`r`n", $Utf8Bom)

            $juncParent = Join-Path $tempRoot 'junc_parent'
            New-TestJunction -Context $ctx -LinkPath $juncParent -TargetPath $targetParent
            $nestedPath = Join-Path $juncParent 'sub\Invoke-ElevatedRunner.ps1'

            $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path $nestedPath } -Pattern 'ReparsePoint detected' -Because 'Test-PathSegmentChainNoReparsePoint'
            $secRes = Test-RunnerPathSecurity -RunnerPath $nestedPath -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($secRes.ok -or $secRes.detail -notmatch 'ReparsePoint detected') {
                throw "Test-RunnerPathSecurity failed to reject intermediate junction: $($secRes | ConvertTo-Json -Compress)"
            }

            Remove-TestJunction -Context $ctx -LinkPath $juncParent
            if (-not (Test-Path -LiteralPath $subInTarget -PathType Container)) { throw 'Junction cleanup removed target sub directory!' }
            'Both runner and helper rejected intermediate junction segment cleanly'
        }

        Invoke-TestCase -Id 'A6-T2-06' -Name 'PipeSecurity negative check and FILE_FLAG_FIRST_PIPE_INSTANCE (maxInstances=1) via PipeSecurityFactory.CreateHardenedPipeSecurity' -Body {
            $weakPs = New-Object System.IO.Pipes.PipeSecurity
            $weakPs.SetAccessRuleProtection($true, $false)
            $weakPs.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-3-4')), [System.IO.Pipes.PipeAccessRights]::ReadWrite, [System.Security.AccessControl.AccessControlType]::Allow)))
            if ($weakPs.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -ceq $expectedPipeSddl) {
                throw 'Weak PipeSecurity matched expected hardened SDDL'
            }

            $hardPs = [AgentElevation.PipeSecurityFactory]::CreateHardenedPipeSecurity()
            $pipeName = 'ag-elev-' + ([Guid]::NewGuid().ToString('N'))
            $s1 = New-Object System.IO.Pipes.NamedPipeServerStream($pipeName, [System.IO.Pipes.PipeDirection]::In, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous, 65536, 0, $hardPs)
            try {
                $null = Assert-Throws {
                    $s2 = New-Object System.IO.Pipes.NamedPipeServerStream($pipeName, [System.IO.Pipes.PipeDirection]::In, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous, 65536, 0, $hardPs)
                    $s2.Dispose()
                } -Because 'duplicate pipe server instance'
            }
            finally { $s1.Dispose() }
            'Weak SDDL distinguished and duplicate pipe instance blocked'
        }

        Invoke-TestCase -Id 'A6-T2-07' -Name 'Helper DLL cache (-BuildCache, byte load, hash-mismatch fallback, concurrent race) & protocol/runner.json mismatch => 1204' -Body {
            Start-BgA6T207
            $cacheDir = $script:BgA6T207.CacheDir
            $staleHelperDll = $script:BgA6T207.StaleHelperDll
            $raceDir = $script:BgA6T207.RaceDir

            $bRes = Wait-BgChild -Context $ctx -Handle $script:BgA6T207.BuildHandle
            if ($bRes.ExitCode -ne 0) { throw "broker_helper.ps1 -BuildCache failed: $($bRes.Stderr)" }
            $bObj = ($bRes.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json
            if (-not $bObj.ok -or -not (Test-Path -LiteralPath $bObj.dllPath -PathType Leaf)) { throw "Invalid -BuildCache output: $($bRes.Stdout)" }
            if (Test-Path -LiteralPath $staleHelperDll) { throw 'Stale helper DLL was not pruned' }

            $modHelperDir = Join-Path $tempRoot 'mod_helper'
            $modCsDir = Join-Path $modHelperDir 'helper'
            New-Item -ItemType Directory -Path $modCsDir -Force | Out-Null
            Copy-Item -LiteralPath $helperPath -Destination (Join-Path $modHelperDir 'broker_helper.ps1') -Force
            Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $modCsDir -Force }
            $modProgramCs = Join-Path $modCsDir 'Program.cs'
            $modCs = ([System.IO.File]::ReadAllText($modProgramCs, $Utf8Strict)) + "`nnamespace AgentElevation { public static class HelperProbeMarker { public const int Magic = 7373; } }`n"
            [System.IO.File]::WriteAllText($modProgramCs, $modCs, $Utf8Bom)
            $modHelperPs = Join-Path $modHelperDir 'broker_helper.ps1'

            $helperBatchSpecs = @(
                @{ Label = 'warm'; PsText = ". '$($helperPath -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$a1 = [AgentElevation.PreflightNative].Assembly; `$a2 = [AgentElevation.BrokerEngine].Assembly; Write-Output ('SAME=' + (`$a1 -eq `$a2) + '|LOC=' + `$a1.Location + '|MOD=' + `$a1.ManifestModule.ScopeName)"; TimeoutMs = 20000 },
                @{ Label = 'fb';   PsText = ". '$($modHelperPs -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$mod = [AgentElevation.PreflightNative].Assembly.ManifestModule.ScopeName; `$t = 'AgentElevation.HelperProbeMarker' -as [type]; `$mg = if (`$null -ne `$t) { `$t::Magic } else { -1 }; Write-Output ('MOD=' + `$mod + '|MAGIC=' + `$mg)"; TimeoutMs = 25000 }
            )
            $helperBatchByLabel = @{}
            foreach ($hr in (Invoke-ChildBatch -Specs $helperBatchSpecs -MaxConcurrency 2)) {
                $helperBatchByLabel[$hr.Label] = $hr
            }

            $warmRes = $helperBatchByLabel['warm']
            if ($warmRes.ExitCode -ne 0 -or $warmRes.Stdout.Trim() -notmatch '^SAME=True\|LOC=\|MOD=AgentElevation\.Helper\.') {
                throw "Expected single precompiled byte-loaded assembly, got exit=$($warmRes.ExitCode) out=$($warmRes.Stdout) err=$($warmRes.Stderr)"
            }
            $fbRes = $helperBatchByLabel['fb']
            if ($fbRes.ExitCode -ne 0 -or $fbRes.Stdout.Trim() -match '^MOD=AgentElevation\.Helper\.' -or $fbRes.Stdout.Trim() -notmatch '\|MAGIC=7373$') {
                throw "Expected in-memory compile fallback on hash mismatch, got exit=$($fbRes.ExitCode) out=$($fbRes.Stdout) err=$($fbRes.Stderr)"
            }
            foreach ($rh in $script:BgA6T207.RaceHandles) {
                $rr = Wait-BgChild -Context $ctx -Handle $rh.Handle
                if ($rr.ExitCode -ne 0) { throw "Concurrent -BuildCache ($($rh.Label)) failed: $($rr.Stderr) $($rr.Stdout)" }
            }
            $dlls = @(Get-ChildItem -LiteralPath $raceDir -Filter 'AgentElevation.Helper.*.dll')
            if ($dlls.Count -ne 1) { throw "Expected exactly 1 cached helper DLL after concurrent build, got $($dlls.Count): $($dlls.Name -join ', ')" }

            [System.IO.File]::WriteAllBytes($bObj.dllPath, [byte[]](0x4E, 0x4F, 0x54, 0x41, 0x44, 0x4C, 0x4C, 0x00))
            $repairObj = Build-BrokerHelperCache -CacheDir $cacheDir
            if (-not $repairObj.ok -or $repairObj.cached -or $repairObj.dllPath -ne $bObj.dllPath) {
                throw "Expected corrupt DLL rebuild (cached=false), got: $($repairObj | ConvertTo-Json -Compress)"
            }
            $repairedAsm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($bObj.dllPath))
            if ($null -eq $repairedAsm.GetType('AgentElevation.PreflightNative', $false) -or $null -eq $repairedAsm.GetType('AgentElevation.BrokerEngine', $false)) {
                throw 'Repaired helper DLL missing AgentElevation.PreflightNative or AgentElevation.BrokerEngine'
            }

            $pDir = Join-Path $tempRoot 'proto_chk'
            New-Item -ItemType Directory -Path $pDir -Force | Out-Null
            $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
            Set-ProtectedAcl -Context $ctx -Path $pDir -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            $pRun = Join-Path $pDir 'Invoke-ElevatedRunner.ps1'
            $pCs = Join-Path $pDir 'RunnerNative.cs'
            $pMf = Join-Path $pDir 'runner.json'
            $resetFiles = {
                [System.IO.File]::WriteAllText($pRun, "# runner v2`r`n", $Utf8Bom)
                [System.IO.File]::WriteAllText($pCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
                $rs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun))
                $cs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
                [System.IO.File]::WriteAllText($pMf, (@{ protocol = 2; runnerSha256 = $rs; nativeSha256 = $cs } | ConvertTo-Json -Compress), $Utf8NoBom)
            }

            & $resetFiles
            if (-not (Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids).ok) {
                throw 'Baseline proto_chk dir failed unexpectedly'
            }

            $expectedMsg = 'Runner outdated or incomplete: re-run Install-ElevationRunner.ps1'
            Remove-Item -LiteralPath $pMf -Force
            $m1 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m1.ok -or $m1.exitCode -ne 1204 -or $m1.detail -ne $expectedMsg) { throw "Missing runner.json mismatch: $($m1 | ConvertTo-Json -Compress)" }

            & $resetFiles; Remove-Item -LiteralPath $pCs -Force
            $m2 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m2.ok -or $m2.exitCode -ne 1204 -or $m2.detail -ne $expectedMsg) { throw "Missing RunnerNative.cs mismatch: $($m2 | ConvertTo-Json -Compress)" }

            & $resetFiles
            $rs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun)); $cs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
            [System.IO.File]::WriteAllText($pMf, (@{ protocol = 1; runnerSha256 = $rs0; nativeSha256 = $cs0 } | ConvertTo-Json -Compress), $Utf8NoBom)
            $m3 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m3.ok -or $m3.exitCode -ne 1204 -or $m3.detail -ne $expectedMsg) { throw "Wrong protocol mismatch: $($m3 | ConvertTo-Json -Compress)" }

            & $resetFiles; [System.IO.File]::WriteAllText($pRun, "# tampered`r`n", $Utf8Bom)
            $m4 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m4.ok -or $m4.exitCode -ne 1204 -or $m4.detail -ne $expectedMsg) { throw "runnerSha256 mismatch: $($m4 | ConvertTo-Json -Compress)" }

            & $resetFiles; [System.IO.File]::WriteAllText($pCs, "namespace Tampered {}`r`n", $Utf8Bom)
            $m5 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m5.ok -or $m5.exitCode -ne 1204 -or $m5.detail -ne $expectedMsg) { throw "nativeSha256 mismatch: $($m5 | ConvertTo-Json -Compress)" }

            & $resetFiles; Set-Content -LiteralPath $pCs -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
            $m6 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if ($m6.ok -or $m6.exitCode -ne 1204 -or $m6.detail -notmatch 'Zone\.Identifier') { throw "Zone.Identifier on RunnerNative.cs not rejected: $($m6 | ConvertTo-Json -Compress)" }

            'Verified helper DLL cache (build/warm/corrupt-repair/fallback/concurrent race) and all 6 runner protocol/completeness checks'
        }

        Invoke-TestCase -Id 'A6-T2-08' -Name 'Dot-sourcing broker_helper.ps1 leaves caller $runnerPath and $cacheDir untouched' -Body {
            $expectedTopRunner = Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1'
            if ($script:runnerPath -cne $expectedTopRunner) {
                throw "Top-level dot-source of broker_helper.ps1 overwrote `$runnerPath: expected '$expectedTopRunner', got '$($script:runnerPath)'"
            }
            $sentinelRunner = 'C:\Sentinel\CustomRunner.ps1'
            $sentinelCache = 'C:\Sentinel\CustomCache'
            $script:savedRunnerTmp = $sentinelRunner
            $cacheDir = $sentinelCache
            . $helperPath
            if ($script:savedRunnerTmp -cne $sentinelRunner) {
                throw "Sentinel mismatch"
            }
            if ($script:runnerPath -cne $expectedTopRunner) {
                throw "Dot-sourcing broker_helper.ps1 altered `$script:runnerPath: expected '$expectedTopRunner', got '$($script:runnerPath)'"
            }
            if ($cacheDir -cne $sentinelCache) {
                throw "Dot-sourcing broker_helper.ps1 overwrote caller `$cacheDir: expected '$sentinelCache', got '$cacheDir'"
            }
            'Dot-sourcing broker_helper.ps1 preserved caller $runnerPath and $cacheDir'
        }

        Invoke-TestCase -Id 'A6-T2-09' -Name 'Negative runner.json scanner (types/leading-zero/dup-key/trailing/UTF-8 -> 1204) & --preflight-only rejects nonexistent runner (1202/1204, never 0)' -Body {
            $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
            $pfExe = Get-SharedHelperExe -Context $ctx

            $pDir = Join-Path $tempRoot 'manifest_scanner'
            New-Item -ItemType Directory -Path $pDir -Force | Out-Null
            Set-ProtectedAcl -Context $ctx -Path $pDir -Rules @(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            )
            $pRun = Join-Path $pDir 'Invoke-ElevatedRunner.ps1'
            $pCs = Join-Path $pDir 'RunnerNative.cs'
            $pMf = Join-Path $pDir 'runner.json'
            [System.IO.File]::WriteAllText($pRun, "# runner v2`r`n", $Utf8Bom)
            [System.IO.File]::WriteAllText($pCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
            $rs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun))
            $cs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))

            [System.IO.File]::WriteAllText($pMf, "{`"protocol`":2,`"extra`":{`"arr`":[1,true,false,null,`"x`"]},`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}", $Utf8NoBom)
            $okExtra = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
            if (-not $okExtra.ok) { throw "Valid runner.json with unknown extra key failed: $($okExtra | ConvertTo-Json -Compress)" }

            $badManifests = @(
                @{ Label = 'malformed'; Bytes = $Utf8NoBom.GetBytes('{not json') },
                @{ Label = 'string-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":`"2`",`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'float-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2.5,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'leading-zero-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":02,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'exponent-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2e0,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'duplicate-key'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"protocol`":2,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'missing-protocol'; Bytes = $Utf8NoBom.GetBytes("{`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'missing-runnerSha'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"nativeSha256`":`"$cs`"}") },
                @{ Label = 'missing-nativeSha'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"runnerSha256`":`"$rs`"}") },
                @{ Label = 'trailing-garbage'; Bytes = $Utf8NoBom.GetBytes("{`"protocol`":2,`"runnerSha256`":`"$rs`",`"nativeSha256`":`"$cs`"} trailing") },
                @{ Label = 'invalid-utf8'; Bytes = [byte[]](0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x32, 0x7D) }
            )
            foreach ($bm in $badManifests) {
                [System.IO.File]::WriteAllBytes($pMf, $bm.Bytes)
                $res = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
                if ($res.ok -or $res.exitCode -ne 1204 -or $res.code -ne 'E_RUNNER_INVALID') {
                    throw "runner.json negative case '$($bm.Label)' did not fail closed with 1204: $($res | ConvertTo-Json -Compress)"
                }
            }

            Start-BgA6T209AppDom
            $adRes = Wait-BgChild -Context $ctx -Handle $script:BgA6T209AppDom
            if ($adRes.ExitCode -ne 0 -or $adRes.Stdout.Trim() -notmatch '\|WEBEXT=False$') {
                throw "PreflightNative.Check loaded System.Web.Extensions or failed: exit=$($adRes.ExitCode) out=$($adRes.Stdout) err=$($adRes.Stderr)"
            }

            foreach ($csName in @('PreflightNative.cs', 'Program.cs')) {
                $stripped = Get-CommentStrippedText -Path (Join-Path $helperCsDir $csName) -StripCComments
                if ($stripped -match 'System\.Text\.RegularExpressions|\bRegex\b') {
                    throw "$csName must not reference System.Text.RegularExpressions or Regex"
                }
            }

            # Tightened contract: nonexistent runner MUST fail closed with 1204 or 1202 (never ok / 0)
            $pfRunCheck = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
            if ($pfRunCheck.ExitCode -ne 0) { throw "--preflight-only exited $($pfRunCheck.ExitCode): $($pfRunCheck.Stderr)" }
            $pfObj = ($pfRunCheck.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
            if ($pfObj.ok -or $pfObj.exitCode -notin @(1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
                throw "Nonexistent runner must fail preflight with 1202 or 1204 (not ok/0): $($pfRunCheck.Stdout)"
            }

            $badCli = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--bogus-flag') -TimeoutMs 10000
            if ($badCli.ExitCode -eq 0) { throw 'Helper EXE --preflight-only should fail non-zero on unknown CLI flag' }

            "Verified $($badManifests.Count) negative runner.json cases, zero System.Web.Extensions/Regex, tightened negative verdict=$($pfObj.code)/$($pfObj.exitCode)"
        }
    }

    if (-not $SkipSla) {
        Invoke-TestCase -Id 'A6-REPO-01' -Name 'Repo broker_helper.ps1 -PreflightOnly SLA (<8s), JSON contract, and helper/*.cs loader' -Body {
            $rawHelper = Get-CommentStrippedText -Path $helperPath
            if ($rawHelper -match "Add-Type\s+-TypeDefinition\s+\`$csharp" -or $rawHelper -match "namespace\s+AgentElevation") {
                throw 'broker_helper.ps1 should load sidecars\broker\helper\*.cs instead of embedding inline C# namespaces'
            }

            $warmBin = Get-SharedHelperCacheDir -Context $ctx
            $res = Invoke-Child -PsFile $helperPath -PsArgs @('-PreflightOnly', '-RunnerPath', 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1', '-CacheDir', $warmBin) -TimeoutMs 8500
            if ($res.ElapsedMs -ge 8000) {
                throw "broker_helper.ps1 -PreflightOnly took $($res.ElapsedMs) ms (>= 8000 ms hard limit)"
            }
            $line = ($res.Stdout.Trim() -split "`r?`n")[-1]
            $obj = $line | ConvertFrom-Json -ErrorAction Stop
            $st = [AgentElevation.PreflightNative]::ProbeSessionState()
            $td = $st.ThreadDesktop
            $isNonInteractive = ($st.SessionId -eq 0 -or $st.WinSta -cne 'WinSta0' -or -not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default' -or $td -like 'exebox-*')
            if ($isNonInteractive) {
                if ($obj.ok -or $obj.code -ne 'E_SESSION_NOT_INTERACTIVE' -or $obj.exitCode -ne 1202) {
                    throw "In non-interactive desktop ($td) expected 1202 E_SESSION_NOT_INTERACTIVE, got: $line (err=$($res.Stderr))"
                }
            } else {
                if ($obj.code -notin @('OK', 'E_RUNNER_INVALID')) {
                    throw "On Default desktop expected OK or E_RUNNER_INVALID, got: $line"
                }
            }
            "PreflightOnly completed in $($res.ElapsedMs) ms: code=$($obj.code) exit=$($obj.exitCode)"
        }

        Invoke-TestCase -Id 'A6-REPO-09' -Name 'Repo AgentElevation.Helper.<sha16>.exe --preflight-only SLA & negative nonexistent-runner verdict (1202/1204, never 0)' -Body {
            $pfExe = Get-SharedHelperExe -Context $ctx
            $slaMs = 1500
            $envSla = 0
            if ([int]::TryParse([string]$env:AE_EXE_PREFLIGHT_SLA_MS, [ref]$envSla) -and $envSla -gt 0) {
                $slaMs = $envSla
            } elseif ($env:AE_PARALLEL_SLA -eq '1') {
                $slaMs = 2000
            }

            $warmRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
            if ($warmRun.ExitCode -ne 0) { throw "Warm --preflight-only exited $($warmRun.ExitCode): $($warmRun.Stderr)" }
            $timedRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
            if ($timedRun.ExitCode -ne 0) { throw "Timed --preflight-only exited $($timedRun.ExitCode): $($timedRun.Stderr)" }
            $pfObj = ($timedRun.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
            if ($pfObj.ok -or $pfObj.exitCode -notin @(1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
                throw "Nonexistent runner must fail preflight with 1202 or 1204 (not ok/0): $($timedRun.Stdout)"
            }
            if ($timedRun.ElapsedMs -ge $slaMs) {
                throw "Helper EXE --preflight-only took $($timedRun.ElapsedMs) ms (>= $slaMs ms SLA)"
            }
            "Helper EXE --preflight-only completed in $($timedRun.ElapsedMs) ms (< $slaMs ms SLA): code=$($pfObj.code) exit=$($pfObj.exitCode)"
        }

        Invoke-TestCase -Id 'A6-REPO-10' -Name 'Real-path Program Files runner --preflight-only SLA (explicit skip when -CiOnly or absent)' -Body {
            if ($CiOnly) {
                Skip-TestCase 'Skipped in -CiOnly (host Program Files runner unavailable on CI)'
            }
            $realRunner = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1'
            if (-not (Test-Path -LiteralPath $realRunner -PathType Leaf)) {
                Skip-TestCase "Real Program Files runner absent: $realRunner"
            }

            $pfExe = Get-SharedHelperExe -Context $ctx
            $slaMs = 1500
            $envSla = 0
            if ([int]::TryParse([string]$env:AE_EXE_PREFLIGHT_SLA_MS, [ref]$envSla) -and $envSla -gt 0) {
                $slaMs = $envSla
            } elseif ($env:AE_PARALLEL_SLA -eq '1') {
                $slaMs = 2000
            }

            $warmRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', $realRunner) -TimeoutMs 10000
            if ($warmRun.ExitCode -ne 0) { throw "Warm real-path --preflight-only exited $($warmRun.ExitCode): $($warmRun.Stderr)" }
            $timedRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', $realRunner) -TimeoutMs 10000
            if ($timedRun.ExitCode -ne 0) { throw "Timed real-path --preflight-only exited $($timedRun.ExitCode): $($timedRun.Stderr)" }
            $pfObj = ($timedRun.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
            if ($pfObj.exitCode -notin @(0, 1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
                throw "Unexpected real-path --preflight-only JSON verdict: $($timedRun.Stdout)"
            }
            if ($timedRun.ElapsedMs -ge $slaMs) {
                throw "Real-path helper EXE --preflight-only took $($timedRun.ElapsedMs) ms (>= $slaMs ms SLA)"
            }
            "Real-path helper EXE --preflight-only completed in $($timedRun.ElapsedMs) ms (< $slaMs ms SLA): code=$($pfObj.code) exit=$($pfObj.exitCode)"
        }
    }
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-PreflightAndSecurity.ps1' -JsonReport $JsonReport)
