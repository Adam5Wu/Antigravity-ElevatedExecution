<#
.SYNOPSIS
Area 3 (part 1): CLI target validation, PE subsystem parsing, -FilePath allowlist,
System32/HKLM PATH isolation, wrapper quoting, and Read-ScriptFileStrict encoding checks.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
    if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) { $AgyNodePath = $resolvedNode }
}

$cliPath = Join-Path $RepoRoot 'tools\Invoke-Elevated.ps1'
Import-ScriptFunctions -Path $cliPath -Name @(
    'Get-PeSubsystemInfo',
    'Test-LocalDriveRoot',
    'Resolve-LocalFsPath',
    'Resolve-AllowedElevatedTarget',
    'Read-ScriptFileStrict',
    'Get-SanitizedSourceMetadata'
)

function New-SyntheticPeFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [uint16]$Magic = 0x020B,
        [uint16]$Subsystem = 3
    )
    $buf = New-Object byte[] 160
    $buf[0] = 0x4D; $buf[1] = 0x5A
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([int32]0x40), 0, $buf, 0x3C, 4)
    $buf[0x40] = 0x50; $buf[0x41] = 0x45
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$Magic), 0, $buf, 0x40 + 24, 2)
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$Subsystem), 0, $buf, 0x40 + 92, 2)
    [System.IO.File]::WriteAllBytes($Path, $buf)
}

function Invoke-CliInProcess {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Params,
        [hashtable]$Env,
        [string]$Location
    )
    $savedEncoding = [Console]::OutputEncoding
    if ($savedEncoding.CodePage -ne 65001) {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    }

    $savedOut = [Console]::Out
    $savedErr = [Console]::Error
    $lastExitVar = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $hasSavedLastExit = ($null -ne $lastExitVar)
    $savedLastExitCode = if ($hasSavedLastExit) { $lastExitVar.Value } else { $null }
    $savedLoc = Get-Location
    $savedEnv = @{}
    if ($Env) {
        foreach ($k in $Env.Keys) {
            $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
        }
    }

    $swOut = New-Object System.IO.StringWriter
    $swErr = New-Object System.IO.StringWriter
    try {
        [Console]::SetOut($swOut)
        [Console]::SetError($swErr)
        if ($Env) {
            foreach ($k in $Env.Keys) {
                $val = if ($null -eq $Env[$k]) { $null } else { [string]$Env[$k] }
                [Environment]::SetEnvironmentVariable($k, $val, 'Process')
            }
        }
        if ($Location) {
            Set-Location -LiteralPath $Location
        }
        $global:LASTEXITCODE = 0
        $null = & $cliPath @Params
        $afterExitVar = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        $exitCode = if ($null -ne $afterExitVar -and $null -ne $afterExitVar.Value) { [int]$afterExitVar.Value } else { 0 }
        return [pscustomobject]@{
            ExitCode = $exitCode
            Stdout   = $swOut.ToString()
            Stderr   = $swErr.ToString()
        }
    }
    finally {
        [Console]::SetOut($savedOut)
        [Console]::SetError($savedErr)
        $swOut.Dispose()
        $swErr.Dispose()
        foreach ($k in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($k, $savedEnv[$k], 'Process')
        }
        if ($hasSavedLastExit) {
            $global:LASTEXITCODE = $savedLastExitCode
        }
        else {
            Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        }
        Set-Location -LiteralPath $savedLoc.Path
        [Console]::OutputEncoding = $savedEncoding
    }
}

$tempRoot = Join-Path $env:TEMP ('ae-area3-parse-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$origLocation = Get-Location

try {
    $sys32 = [System.Environment]::SystemDirectory
    $winRoot = $env:SystemRoot

    # --- TIER 1 ---
    Invoke-TestCase -Id 'A3-T1-01' -Name 'Real Get-PeSubsystemInfo on Windows System32, Windows, and SysWOW64 binaries' -Body {
        $expected = @(
            @{ Path = "$sys32\whoami.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\cmd.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\sc.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\notepad.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$sys32\msiexec.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$winRoot\regedit.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$winRoot\SysWOW64\cmd.exe"; Sub = 3; Magic = 0x010B },
            @{ Path = "$winRoot\SysWOW64\notepad.exe"; Sub = 2; Magic = 0x010B }
        )
        foreach ($item in $expected) {
            $info = Get-PeSubsystemInfo -Path $item.Path
            if ($info.Subsystem -ne $item.Sub) {
                throw "PE mismatch for $($item.Path): got Sub=$($info.Subsystem)"
            }
        }
        "Verified PE32/PE32+ subsystems across all $($expected.Count) real Windows binaries"
    }

    Invoke-TestCase -Id 'A3-T1-02' -Name 'Real Resolve-AllowedElevatedTarget accepts .exe, .com, .msc, .cpl, and .msi targets' -Body {
        $dummyCom = Join-Path $tempRoot 'tool.com'
        New-SyntheticPeFile -Path $dummyCom -Magic 0x020B -Subsystem 3
        $dummyMsi = Join-Path $tempRoot 'installer.msi'
        [System.IO.File]::WriteAllBytes($dummyMsi, [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))

        $targets = @(
            @{ In = "$sys32\whoami.exe"; Sub = 'CUI' },
            @{ In = $dummyCom; Sub = 'CUI' },
            @{ In = "$sys32\certmgr.msc"; Sub = 'MSC' },
            @{ In = "$sys32\appwiz.cpl"; Sub = 'CPL' },
            @{ In = $dummyMsi; Sub = 'MSI' }
        )
        foreach ($t in $targets) {
            $meta = Resolve-AllowedElevatedTarget -TargetPath $t.In
            if ($meta.subsystem -ne $t.Sub) { throw "Expected $($t.Sub) for $($t.In), got $($meta.subsystem)" }
        }
        'Accepted all 5 allowlisted extensions (.exe, .com, .msc, .cpl, .msi)'
    }

    Invoke-TestCase -Id 'A3-T1-03' -Name 'Real unqualified System32/HKLM PATH resolution and synthetic PE target acceptance' -Body {
        $t1 = Resolve-AllowedElevatedTarget -TargetPath 'whoami.exe'
        if ($t1.canonicalPath -ine "$sys32\whoami.exe" -or $t1.subsystem -ne 'CUI') {
            throw "Unexpected whoami resolution: $($t1 | ConvertTo-Json -Compress)"
        }

        $t2 = Resolve-AllowedElevatedTarget -TargetPath 'regedit.exe'
        if ($t2.canonicalPath -ine "$winRoot\regedit.exe" -or $t2.subsystem -ne 'GUI') {
            throw "Unexpected regedit resolution: $($t2 | ConvertTo-Json -Compress)"
        }

        $unsignedExe = Join-Path $tempRoot 'unsigned.exe'
        New-SyntheticPeFile -Path $unsignedExe -Magic 0x020B -Subsystem 3
        $t3 = Resolve-AllowedElevatedTarget -TargetPath $unsignedExe
        if ($t3.canonicalPath -ine $unsignedExe -or $t3.subsystem -ne 'CUI') {
            throw "Unexpected synthetic PE resolution: $($t3 | ConvertTo-Json -Compress)"
        }

        "Resolved whoami.exe ($($t1.subsystem)), regedit.exe ($($t2.subsystem)), and synthetic PE ($($t3.subsystem))"
    }

    Invoke-TestCase -Id 'A3-T1-05' -Name 'Synthetic PE32 (0x10B) and PE32+ (0x20B) fixtures parse accurately' -Body {
        $pe32Gui = Join-Path $tempRoot 'syn32_gui.exe'
        $pe64Cui = Join-Path $tempRoot 'syn64_cui.exe'
        New-SyntheticPeFile -Path $pe32Gui -Magic 0x010B -Subsystem 2
        New-SyntheticPeFile -Path $pe64Cui -Magic 0x020B -Subsystem 3
        $i1 = Get-PeSubsystemInfo -Path $pe32Gui
        $i2 = Get-PeSubsystemInfo -Path $pe64Cui
        if ($i1.Subsystem -ne 2) { throw 'PE32 mismatch' }
        if ($i2.Subsystem -ne 3) { throw 'PE32+ mismatch' }
        'Parsed synthetic PE32 (0x010B GUI=2) and PE32+ (0x020B CUI=3)'
    }

    # --- TIER 2 ---
    Invoke-TestCase -Id 'A3-T2-01' -Name 'Reject disallowed extensions (.bat, .cmd, .lnk, .vbs, .js) with INVALID_ARGS' -Body {
        $badExts = @('run.bat', 'run.cmd', 'shortcut.lnk', 'script.vbs', 'helper.js')
        foreach ($name in $badExts) {
            $fp = Join-Path $tempRoot $name
            [System.IO.File]::WriteAllText($fp, 'echo hi', $Utf8NoBom)
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $fp } -Pattern 'INVALID_ARGS \(1206\)' -Because $name
        }
        "Rejected all $($badExts.Count) disallowed extensions"
    }

    Invoke-TestCase -Id 'A3-T2-02' -Name 'Reject directories, URIs (https/file), empty string, and missing files' -Body {
        $subDir = Join-Path $tempRoot 'folder_target'
        New-Item -ItemType Directory -Path $subDir -Force | Out-Null
        $inputs = @($subDir, 'https://example.com/setup.exe', 'file:///C:/Windows/System32/whoami.exe', '   ', (Join-Path $tempRoot 'nonexistent.exe'))
        foreach ($inp in $inputs) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $inp } -Pattern 'INVALID_ARGS \(1206\)' -Because "input [$inp]"
        }
        "Rejected all $($inputs.Count) non-file/URI/missing inputs"
    }

    Invoke-TestCase -Id 'A3-T2-03' -Name 'Reject .ps1 in -FilePath with explicit -ScriptFile redirect guidance' -Body {
        $psFile = Join-Path $tempRoot 'my_script.ps1'
        [System.IO.File]::WriteAllText($psFile, 'Write-Host hi', $Utf8NoBom)
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $psFile } -Pattern '-ScriptFile' -Because '.ps1 in -FilePath'
        'Rejected .ps1 with explicit -ScriptFile redirect message'
    }

    Invoke-TestCase -Id 'A3-T2-04' -Name 'Rogue CWD binary isolation (ignores planted CWD\whoami.exe)' -Body {
        $rogueDir = Join-Path $tempRoot 'rogue_workdir'
        New-Item -ItemType Directory -Path $rogueDir -Force | Out-Null
        $rogueWhoami = Join-Path $rogueDir 'whoami.exe'
        New-SyntheticPeFile -Path $rogueWhoami -Magic 0x020B -Subsystem 2

        Push-Location -LiteralPath $rogueDir
        try {
            $meta = Resolve-AllowedElevatedTarget -TargetPath 'whoami.exe'
            if ($meta.canonicalPath -ine "$sys32\whoami.exe" -or $meta.subsystem -ne 'CUI') {
                throw "Rogue CWD binary hijacked resolution! Got $($meta.canonicalPath) ($($meta.subsystem))"
            }
            "Ignored rogue $rogueWhoami; resolved $($meta.canonicalPath)"
        }
        finally {
            Pop-Location
        }
    }

    Invoke-TestCase -Id 'A3-T2-05' -Name 'Reject malformed, truncated, non-MZ, bad-e_lfanew, and NATIVE PE binaries' -Body {
        $nonMz = Join-Path $tempRoot 'non_mz.exe'
        [System.IO.File]::WriteAllBytes($nonMz, ([byte[]](0x00) * 160))

        $trunc = Join-Path $tempRoot 'trunc.exe'
        [System.IO.File]::WriteAllBytes($trunc, [byte[]](0x4D, 0x5A, 0x90, 0x00))

        $badOffset = Join-Path $tempRoot 'bad_lfanew.exe'
        $b = New-Object byte[] 128
        $b[0] = 0x4D; $b[1] = 0x5A
        [System.Buffer]::BlockCopy([BitConverter]::GetBytes([int32]99999), 0, $b, 0x3C, 4)
        [System.IO.File]::WriteAllBytes($badOffset, $b)

        $badMagic = Join-Path $tempRoot 'bad_magic.exe'
        New-SyntheticPeFile -Path $badMagic -Magic 0x9999 -Subsystem 3

        $nativeSub = Join-Path $tempRoot 'native_sub.exe'
        New-SyntheticPeFile -Path $nativeSub -Magic 0x020B -Subsystem 1

        foreach ($f in @($nonMz, $trunc, $badOffset, $badMagic)) {
            $null = Assert-Throws { Get-PeSubsystemInfo -Path $f } -Because $f
        }
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $nativeSub } -Pattern 'INVALID_ARGS \(1206\)' -Because 'Subsystem=1'
        'Rejected all 5 malformed/unsupported PE binaries'
    }

    Invoke-TestCase -Id 'A3-T2-07' -Name 'Reject UNC (\\ and //), Win32 device (\\?\ and \\.\), and provider paths with INVALID_ARGS' -Body {
        $uncAndDeviceInputs = @(
            '\\127.0.0.1\c$\Windows\System32\whoami.exe',
            '//127.0.0.1/c$/Windows/System32/whoami.exe',
            '\/127.0.0.1\c$\Windows\System32\whoami.exe',
            '\\?\C:\Windows\System32\whoami.exe',
            '\\.\pipe\foo',
            'Microsoft.PowerShell.Core\FileSystem::\\127.0.0.1\c$\Windows\System32\whoami.exe'
        )
        foreach ($inp in $uncAndDeviceInputs) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $inp } -Pattern 'INVALID_ARGS \(1206\)' -Because "UNC/device [$inp]"
        }
        "Rejected all $($uncAndDeviceInputs.Count) UNC/device/provider inputs with INVALID_ARGS (1206)"
    }

    Invoke-TestCase -Id 'A3-T2-08' -Name 'Unqualified-name probing only considers allowlisted extensions and never shadows by .bat/.vbs; invalid names rejected' -Body {
        $t = Resolve-AllowedElevatedTarget -TargetPath 'whoami'
        if ($t.canonicalPath -ine "$sys32\whoami.exe") { throw "Extensionless whoami must resolve to System32 .exe, got $($t.canonicalPath)" }
        $t = Resolve-AllowedElevatedTarget -TargetPath 'regedit'
        if ($t.canonicalPath -ine "$winRoot\regedit.exe") { throw "Extensionless regedit must resolve via HKLM PATH, got $($t.canonicalPath)" }
        foreach ($bad in @('whoami.bat', 'cmd.vbs', 'setup.js', 'who*ami', 'a|b', 'x:y', '   ')) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $bad } -Pattern 'INVALID_ARGS \(1206\)' -Because "unqualified [$bad]"
        }
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath 'whoami.bat' } -Pattern 'Disallowed extension' -Because 'bat is never probed or resolved'
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath 'definitely_not_a_real_tool_7f3a9' } -Pattern 'not found in System32 or HKLM PATH' -Because 'missing name'
        'Extensionless names resolve only to allowlisted types; disallowed extensions and invalid names fail with INVALID_ARGS'
    }

    Invoke-TestCase -Id 'A3-T2-09' -Name 'Reject -ScriptFile -Encoding oem (1206), invalid UTF-8 bytes, and non-.ps1 -ScriptFile while retaining oem child decoding' -Body {
        $badUtf8File = Join-Path $tempRoot 'invalid_utf8_oem.ps1'
        $rawBytes = [byte[]](0xD6, 0xD0, 0x0D, 0x0A)
        [System.IO.File]::WriteAllBytes($badUtf8File, $rawBytes)

        $msg = Assert-Throws { Read-ScriptFileStrict -Path $badUtf8File -EncodingHint 'auto' } -Pattern 'INVALID_ARGS \(1206\): .*invalid UTF-8 bytes \(save the script as UTF-8 or UTF-16\)\.' -Because 'invalid UTF-8 in auto mode'

        $emptyAppData = Join-Path $tempRoot 'empty_appdata_oem'
        New-Item -ItemType Directory -Path $emptyAppData -Force | Out-Null
        $noSidecarEnv = @{ ANTIGRAVITY_APP_DATA_DIR = $emptyAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }

        $validPs1 = Join-Path $tempRoot 'valid_utf8.ps1'
        [System.IO.File]::WriteAllText($validPs1, "Write-Output 'ok'`r`n", $Utf8NoBom)
        $rOemReject = Invoke-CliInProcess -Params @{ ScriptFile = $validPs1; Encoding = 'oem'; Reason = 'reject scriptfile oem' } -Env $noSidecarEnv
        if ($rOemReject.ExitCode -ne 1206 -or ($rOemReject.Stdout + $rOemReject.Stderr) -notmatch 'INVALID_ARGS') {
            throw "Expected INVALID_ARGS (1206) on -ScriptFile -Encoding oem, got exit=$($rOemReject.ExitCode) out=$($rOemReject.Stdout) err=$($rOemReject.Stderr)"
        }

        $badExt = Join-Path $tempRoot 'not_ps1.txt'
        [System.IO.File]::WriteAllText($badExt, "Write-Output 'ok'`r`n", $Utf8NoBom)
        $rExtReject = Invoke-CliInProcess -Params @{ ScriptFile = $badExt; Reason = 'reject non-ps1 scriptfile' } -Env $noSidecarEnv
        if ($rExtReject.ExitCode -ne 1206 -or ($rExtReject.Stdout + $rExtReject.Stderr) -notmatch 'INVALID_ARGS') {
            throw "Expected INVALID_ARGS (1206) on non-.ps1 -ScriptFile, got exit=$($rExtReject.ExitCode) out=$($rExtReject.Stdout) err=$($rExtReject.Stderr)"
        }

        # Non-ScriptFile modes (ScriptBlock/ScriptText/FilePath) still accept -Encoding oem for child stream decoding
        # (reaches SIDECAR_UNAVAILABLE 1203 rather than INVALID_ARGS 1206 when sidecar is absent).
        foreach ($modeParams in @(
            @{ ScriptBlock = { Write-Output 1 }; Encoding = 'oem'; Reason = 'scriptblock oem ok' },
            @{ ScriptText = 'Write-Output 1'; Encoding = 'oem'; Reason = 'scripttext oem ok' },
            @{ FilePath = "$sys32\whoami.exe"; Encoding = 'oem'; Reason = 'filepath oem ok' }
        )) {
            $rMode = Invoke-CliInProcess -Params $modeParams -Env $noSidecarEnv
            if ($rMode.ExitCode -ne 1203) {
                throw "Non-ScriptFile mode with -Encoding oem should pass validation and fail at missing sidecar (1203), got $($rMode.ExitCode): $($rMode.Stderr)"
            }
        }

        "Rejected -ScriptFile -Encoding oem, non-.ps1, and invalid UTF-8 (1206: $msg); retained oem on non-ScriptFile modes"
    }

    Invoke-TestCase -Id 'A3-REPO-03' -Name 'Repo tools\Invoke-Elevated.ps1 rejects UNC/device paths across -FilePath, -ScriptFile, -WorkDir, and non-FileSystem CWD' -Body {
        $emptyAppData = Join-Path $tempRoot 'empty_appdata_unc'
        New-Item -ItemType Directory -Path $emptyAppData -Force | Out-Null
        $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $emptyAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }

        $probes = @(
            @{ Label = 'FilePath UNC'; Params = @{ FilePath = '\\127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'unc test' } },
            @{ Label = 'FilePath fwd UNC'; Params = @{ FilePath = '//127.0.0.1/c$/Windows/System32/whoami.exe'; Reason = 'fwd unc test' } },
            @{ Label = 'FilePath mixed UNC'; Params = @{ FilePath = '\/127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'mixed unc test' } },
            @{ Label = 'FilePath Win32 device'; Params = @{ FilePath = '\\?\C:\Windows\System32\whoami.exe'; Reason = 'device test' } },
            @{ Label = 'FilePath pipe device'; Params = @{ FilePath = '\\.\pipe\foo'; Reason = 'pipe test' } },
            @{ Label = 'FilePath provider UNC'; Params = @{ FilePath = 'Microsoft.PowerShell.Core\FileSystem::\\127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'provider test' } },
            @{ Label = 'ScriptFile UNC'; Params = @{ ScriptFile = '\\127.0.0.1\c$\nonexistent.ps1'; Reason = 'script unc test' } },
            @{ Label = 'ScriptFile fwd UNC'; Params = @{ ScriptFile = '//127.0.0.1/c$/nonexistent.ps1'; Reason = 'script fwd unc test' } },
            @{ Label = 'ScriptFile Win32 device'; Params = @{ ScriptFile = '\\?\C:\nonexistent.ps1'; Reason = 'script device test' } },
            @{ Label = 'WorkDir UNC'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '\\127.0.0.1\c$\Windows'; Reason = 'workdir unc test' } },
            @{ Label = 'WorkDir fwd UNC'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '//127.0.0.1/c$/Windows'; Reason = 'workdir fwd unc test' } },
            @{ Label = 'WorkDir Win32 device'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '\\?\C:\Windows'; Reason = 'workdir device test' } },
            @{ Label = 'Relative FilePath from HKLM CWD'; Location = 'HKLM:\'; Params = @{ FilePath = '.\whoami.exe'; WorkDir = 'C:\Windows'; Reason = 'cwd hklm filepath' } },
            @{ Label = 'Relative ScriptFile from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptFile = '.\test.ps1'; WorkDir = 'C:\Windows'; Reason = 'cwd hklm scriptfile' } },
            @{ Label = 'Relative WorkDir from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '.'; Reason = 'cwd hklm workdir' } },
            @{ Label = 'Default WorkDir from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptBlock = { Write-Output 'hi' }; Reason = 'cwd hklm default workdir' } }
        )

        foreach ($pr in $probes) {
            $loc = if ($pr.ContainsKey('Location')) { $pr.Location } else { '' }
            $res = Invoke-CliInProcess -Params $pr.Params -Env $envMap -Location $loc
            if ($res.ExitCode -ne 1206 -or $res.Stdout -notmatch '\[elevated-exec\] OUTCOME=INVALID_ARGS EXIT=1206') {
                throw "Probe '$($pr.Label)' expected ExitCode=1206 and OUTCOME=INVALID_ARGS EXIT=1206, got exit=$($res.ExitCode) out=$($res.Stdout) err=$($res.Stderr)"
            }
        }
        "Verified all $($probes.Count) UNC/device/CWD negative CLI probes returned INVALID_ARGS (1206) synchronously"
    }

    Invoke-TestCase -Id 'A3-REPO-01' -Name 'Repo tools\Invoke-Elevated.ps1 negative rejections (.bat/.cmd/.lnk/dir/URI/.ps1, non-.ps1 ScriptFile, ScriptFile oem, missing sidecar)' -Body {
        $emptyAppData = Join-Path $tempRoot 'empty_appdata_repo01'
        New-Item -ItemType Directory -Path $emptyAppData -Force | Out-Null
        $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $emptyAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }

        $batFile = Join-Path $tempRoot 'repo_test.bat'
        $cmdFile = Join-Path $tempRoot 'repo_test.cmd'
        $lnkFile = Join-Path $tempRoot 'repo_test.lnk'
        $psFile = Join-Path $tempRoot 'repo_test.ps1'
        $txtFile = Join-Path $tempRoot 'repo_test.txt'
        $dirTarget = Join-Path $tempRoot 'repo_dir_target'
        [System.IO.File]::WriteAllText($batFile, "@echo off`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($cmdFile, "@echo off`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($lnkFile, "dummy-lnk`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($psFile, "Write-Output 'ok'`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($txtFile, "Write-Output 'ok'`r`n", $Utf8NoBom)
        New-Item -ItemType Directory -Path $dirTarget -Force | Out-Null

        $probes = @(
            @{ Label = '.bat'; Params = @{ FilePath = $batFile; Reason = 'test .bat' } },
            @{ Label = '.cmd'; Params = @{ FilePath = $cmdFile; Reason = 'test .cmd' } },
            @{ Label = '.lnk'; Params = @{ FilePath = $lnkFile; Reason = 'test .lnk' } },
            @{ Label = 'directory'; Params = @{ FilePath = $dirTarget; Reason = 'test directory' } },
            @{ Label = 'URI'; Params = @{ FilePath = 'https://example.com/setup.exe'; Reason = 'test URI' } },
            @{ Label = '.ps1'; Params = @{ FilePath = $psFile; Reason = 'test ps1' } },
            @{ Label = 'ScriptFile .txt'; Params = @{ ScriptFile = $txtFile; Reason = 'test non-ps1 scriptfile' } },
            @{ Label = 'ScriptFile oem'; Params = @{ ScriptFile = $psFile; Encoding = 'oem'; Reason = 'test scriptfile oem' } }
        )

        foreach ($p in $probes) {
            $r = Invoke-CliInProcess -Params $p.Params -Env $envMap
            $combined = $r.Stdout + "`n" + $r.Stderr
            if ($r.ExitCode -ne 1206 -or $combined -notmatch 'INVALID_ARGS') {
                throw "Expected 1206 INVALID_ARGS for $($p.Label), got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
            }
            if ($p.Label -eq '.ps1' -and $combined -notmatch 'ScriptFile') {
                throw "Expected ScriptFile hint for .ps1, got out=$($r.Stdout) err=$($r.Stderr)"
            }
        }

        $rNoSidecar = Invoke-CliInProcess -Params @{ ScriptText = 'Write-Output 1'; Reason = 'test no sidecar' } -Env $envMap
        if ($rNoSidecar.ExitCode -ne 1203 -or $rNoSidecar.Stdout -notmatch 'OUTCOME=SIDECAR_UNAVAILABLE EXIT=1203') {
            throw "Expected 1203 SIDECAR_UNAVAILABLE, got exit=$($rNoSidecar.ExitCode) out=$($rNoSidecar.Stdout) err=$($rNoSidecar.Stderr)"
        }
        'Verified ExitCode=1206 INVALID_ARGS on .bat/.cmd/.lnk/dir/URI/.ps1/ScriptFile-non-ps1/ScriptFile-oem, and SIDECAR_UNAVAILABLE (1203)'
    }
    Invoke-RegisteredTestCases -Salt 'Test-CliParsingAndSubsystem'
}
finally {
    Set-Location -LiteralPath $origLocation
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

exit (Complete-TestModule -Module 'Test-CliParsingAndSubsystem.ps1' -JsonReport $JsonReport)
