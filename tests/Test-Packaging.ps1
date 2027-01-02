<#
.SYNOPSIS
Area 2 (part 3): Register-Plugin Mirror-PluginFiles bundling, -Force guard,
-LinkSource cleanup, and standalone release zip build/unpack verification.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-pack-'
$tempRoot = $ctx.TempRoot
$helperPath = $ctx.HelperPath
$helperCsDir = $ctx.HelperCsDir
$installerPath = $ctx.InstallerPath

. (Join-Path $RepoRoot 'shared\test\ReleaseSmokeCheck.ps1')
. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    Invoke-TestCase -Id 'A2-T1-08' -Name 'Register-Plugin uses Mirror-PluginFiles, bundles ui/*.js + shared/, drops stale files, merges sidecar.json, and -LinkSource clears broker copies' -Body {
        $fakeSrc = Join-Path $tempRoot 'reg_src'
        $files = [ordered]@{
            'plugin.json' = '{"name":"x"}'; 'README.md' = 'r'; 'CHANGELOG.md' = 'ch'; 'LICENSE' = 'l'; 'assets\logo.svg' = '<svg/>'; 'assets\modal-dark.png' = 'png'; 'assets\modal-light.png' = 'png'; 'assets\panel-dark.png' = 'png'; 'assets\panel-light.png' = 'png'; 'assets\shot.png' = 'png'
            'docs\ARCHITECTURE.md' = '# arch'; 'docs\SECURITY.md' = '# sec'; 'docs\IPC.md' = '# ipc'; 'docs\ipc-requests.v2.schema.json' = '{}'
            'tools\Invoke-Elevated.ps1' = '#cli'; 'skills\elevated-execution\SKILL.md' = 's'; 'scripts\screenshots\capture-screenshots.mjs' = 's'
            'sidecars\broker\package.json' = '{}'; 'sidecars\broker\main.mjs' = 'm'; 'sidecars\broker\extra_module.mjs' = 'e'
            'sidecars\broker\broker_helper.ps1' = 'h'; 'sidecars\broker\helper_hash.ps1' = '#hh'; 'sidecars\broker\helper\Program.cs' = 'c'; 'sidecars\broker\helper\BrokerEngine.cs' = 'e'
            'sidecars\broker\index.html' = 'i'; 'sidecars\broker\styles.css' = 'c'; 'sidecars\broker\app.js' = 'a'; 'sidecars\broker\ui\activeJob.js' = 'u'
            'sidecars\broker\sidecar.json' = '{"command":"node","args":["main.mjs"],"env":{"FOO":"bar"},"x_custom":{"keep":[1,2]},"ui_config":{"views":[{"path":"/"},{"path":"/second"}]}}'
        }
        foreach ($rel in $files.Keys) {
            $p = Join-Path $fakeSrc $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, $files[$rel], $Utf8NoBom)
        }
        foreach ($shDir in @('ps', 'js', 'ui', 'test')) {
            if (Test-Path -LiteralPath (Join-Path $RepoRoot "shared\$shDir")) {
                Copy-Item -LiteralPath (Join-Path $RepoRoot "shared\$shDir") -Destination (Join-Path $fakeSrc "shared\$shDir") -Recurse -Force
            }
        }
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'shared\LICENSE') -Destination (Join-Path $fakeSrc 'shared\LICENSE') -Force
        $fakeReg = Join-Path $fakeSrc 'Register-Plugin.ps1'
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'Register-Plugin.ps1') -Destination $fakeReg -Force

        $unsafeDest = Join-Path $tempRoot 'reg_unsafe'
        New-Item -ItemType Directory -Path $unsafeDest -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $unsafeDest 'unrelated.txt'), 'keep', $Utf8NoBom)
        Assert-Throws -Body { & $fakeReg -PluginRoot $unsafeDest 6>$null } -ExpectedPattern 'Force' -Message 'Register-Plugin safety guard'

        $dest = Join-Path $tempRoot 'reg_dest'
        foreach ($stale in @('sidecars\broker\old_module.mjs', 'assets\old-screenshot.png', 'docs\old_doc.md', 'tools\gone.ps1', 'sidecars\broker\ui\old.js')) {
            $p = Join-Path $dest $stale
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, 'stale', $Utf8NoBom)
        }

        $null = & $fakeReg -PluginRoot $dest -Force 6>$null
        foreach ($rel in @('plugin.json', 'README.md', 'CHANGELOG.md', 'LICENSE', 'assets\logo.svg', 'assets\modal-dark.png', 'assets\modal-light.png', 'assets\panel-dark.png', 'assets\panel-light.png', 'assets\shot.png', 'docs\ARCHITECTURE.md', 'docs\SECURITY.md', 'docs\IPC.md', 'docs\ipc-requests.v2.schema.json', 'tools\Invoke-Elevated.ps1', 'skills\elevated-execution\SKILL.md', 'sidecars\broker\main.mjs', 'sidecars\broker\extra_module.mjs', 'sidecars\broker\helper_hash.ps1', 'sidecars\broker\helper\Program.cs', 'sidecars\broker\helper\BrokerEngine.cs', 'sidecars\broker\app.js', 'sidecars\broker\ui\activeJob.js', 'shared\js\classicUiBundle.mjs', 'shared\js\dataDir.mjs', 'shared\js\fsAtomic.mjs', 'shared\js\sidecarBootstrap.mjs', 'shared\ui\components.css', 'shared\ui\sidecarClient.js', 'shared\ui\themeSync.js', 'shared\ui\themeTokens.css', 'shared\ui\toast.js', 'shared\ui\twoClickArm.js')) {
            if (-not (Test-Path -LiteralPath (Join-Path $dest $rel) -PathType Leaf)) { throw "Bundle missing $rel" }
        }
        foreach ($rel in @('assets\old-screenshot.png', 'docs\old_doc.md', 'docs\ipc-requests.v1.schema.json', 'scripts', 'sidecars\broker\old_module.mjs', 'tools\gone.ps1', 'sidecars\broker\ui\old.js', 'sidecars\broker\ui\theme.js', 'sidecars\broker\ui\twoClick.js', 'sidecars\broker\ui\api.js', 'shared\test')) {
            if (Test-Path -LiteralPath (Join-Path $dest $rel)) { throw "Bundle must not contain $rel" }
        }
        $sc = [System.IO.File]::ReadAllText((Join-Path $dest 'sidecars\broker\sidecar.json'), $Utf8Strict) | ConvertFrom-Json
        if (@($sc.args).Count -ne 1 -or $sc.args[0] -ne 'main.mjs') { throw "args mismatch: $($sc.args -join ',')" }
        if ($sc.env.FOO -ne 'bar' -or -not $sc.env.ELEVATED_EXEC_SYNCED_AT) { throw "env merge failed: $($sc.env | ConvertTo-Json -Compress)" }
        if (@($sc.x_custom.keep).Count -ne 2 -or @($sc.ui_config.views).Count -ne 2) { throw "unknown keys/extra views dropped: $($sc | ConvertTo-Json -Depth 8 -Compress)" }
        if (Test-HasBom ([System.IO.File]::ReadAllBytes((Join-Path $dest 'sidecars\broker\sidecar.json')))) { throw 'sidecar.json must not have a BOM' }
        if (Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Filter '*.tmp') { throw 'temp sidecar left behind' }

        $null = & $fakeReg -PluginRoot $dest -LinkSource -Force 6>$null
        $destToolsDir = Join-Path $dest 'tools'
        $ctx.JunctionsToCleanup.Add($destToolsDir) | Out-Null
        $toolsItem = Get-Item -LiteralPath $destToolsDir -Force
        if (($toolsItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            throw 'Link mode must create a tools\ junction'
        }
        $left = @(Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Recurse -File | ForEach-Object { $_.Name })
        if ($left.Count -ne 1 -or $left[0] -ne 'sidecar.json') { throw "Link mode must leave only sidecar.json in broker dir, got: $($left -join ',')" }
        if (Test-Path -LiteralPath (Join-Path $dest 'shared')) { throw 'Link mode must remove bundled shared directory' }
        $leftDirs = @(Get-ChildItem -LiteralPath (Join-Path $dest 'sidecars\broker') -Recurse -Directory)
        if ($leftDirs.Count -ne 0) { throw "Link mode left empty subdirectories behind: $(($leftDirs | ForEach-Object { $_.FullName }) -join ',')" }
        $sc2 = [System.IO.File]::ReadAllText((Join-Path $dest 'sidecars\broker\sidecar.json'), $Utf8Strict) | ConvertFrom-Json
        $expectedSuffix = (Split-Path -Leaf $tempRoot) + '/reg_src/sidecars/broker/main.mjs'
        if (@($sc2.args).Count -ne 1 -or $sc2.args[0] -match '\\' -or (-not $sc2.args[0].EndsWith($expectedSuffix)) -or (-not (Test-Path -LiteralPath $sc2.args[0] -PathType Leaf))) {
            throw "link args mismatch: got=$($sc2.args -join ',') expectedSuffix=$expectedSuffix"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $fakeSrc 'sidecars\broker\extra_module.mjs'))) { throw 'source was modified' }

        # Round-trip -LinkSource -> standalone: pre-sync tools\ reparse-point removal
        $null = & $fakeReg -PluginRoot $dest -Force 6>$null
        $null = $ctx.JunctionsToCleanup.Remove($destToolsDir)
        $toolsItemAfter = Get-Item -LiteralPath $destToolsDir -Force
        if (($toolsItemAfter.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Standalone round-trip must remove existing tools\ reparse point before syncing'
        }
        $cliAfter = Get-Item -LiteralPath (Join-Path $destToolsDir 'Invoke-Elevated.ps1') -Force
        if (($cliAfter.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Standalone round-trip tools\Invoke-Elevated.ps1 must be a standalone file'
        }
        foreach ($rel in @('sidecars\broker\helper_hash.ps1', 'shared\js\fsAtomic.mjs')) {
            if (-not (Test-Path -LiteralPath (Join-Path $dest $rel) -PathType Leaf)) { throw "Round-trip standalone bundle missing $rel" }
        }
        'Verified Mirror-PluginFiles bundle, -Force safety guard, ui/*.js + shared/ inclusion, bundled PNG screenshots, stale removal, sidecar.json merge, -LinkSource cleanup, and -LinkSource -> standalone round-trip'
    }

    Invoke-TestCase -Id 'A2-REPO-02' -Name 'Build-PluginRelease builds standalone zip + SHA256SUMS.txt and unpacks cleanly for isolated Register-Plugin' -Body {
        . (Join-Path $RepoRoot 'shared\ps\Mirror-PluginFiles.ps1')
        $plugin = [System.IO.File]::ReadAllText((Join-Path $RepoRoot 'plugin.json'), $Utf8Strict) | ConvertFrom-Json
        $tagName = 'v' + [string]$plugin.version

        $prevNodeEnv = [Environment]::GetEnvironmentVariable('AGY_NODE_PATH', 'Process')
        if ([string]::IsNullOrWhiteSpace($prevNodeEnv) -and -not [string]::IsNullOrWhiteSpace($ctx.AgyNodePath) -and (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) {
            [Environment]::SetEnvironmentVariable('AGY_NODE_PATH', $ctx.AgyNodePath, 'Process')
        }
        try {
            $smoke = Invoke-PluginReleaseSmokeCheck `
                -RepoRoot $RepoRoot `
                -TagName $tagName `
                -WorkDir (Join-Path $tempRoot 'rel_smoke') `
                -SidecarRelDir 'sidecars\broker' `
                -SidecarExportName 'startBroker' `
                -RequiredUnpackedRelPaths @(
                    'shared\ps\Mirror-PluginFiles.ps1',
                    'shared\ps\PsPrimitives.ps1',
                    'shared\ui\themeTokens.css',
                    'shared\ui\components.css',
                    'shared\ui\toast.js'
                ) `
                -ForbiddenUnpackedRelPaths @('docs\ipc-requests.v1.schema.json') `
                -RequiredInstalledRelPaths @(
                    'plugin.json',
                    'LICENSE',
                    'README.md',
                    'assets\modal-dark.png',
                    'assets\modal-light.png',
                    'assets\panel-dark.png',
                    'assets\panel-light.png',
                    'docs\IPC.md',
                    'docs\ipc-requests.v2.schema.json',
                    'tools\Invoke-Elevated.ps1',
                    'sidecars\broker\main.mjs',
                    'sidecars\broker\helper_hash.ps1',
                    'sidecars\broker\app.js',
                    'sidecars\broker\ui\activeJob.js',
                    'shared\js\classicUiBundle.mjs',
                    'shared\js\dataDir.mjs',
                    'shared\js\fsAtomic.mjs',
                    'shared\js\sidecarBootstrap.mjs',
                    'shared\ui\components.css',
                    'shared\ui\sidecarClient.js',
                    'shared\ui\themeSync.js',
                    'shared\ui\themeTokens.css',
                    'shared\ui\toast.js',
                    'shared\ui\twoClickArm.js'
                ) `
                -ForbiddenInstalledRelPaths @(
                    'docs\ipc-requests.v1.schema.json',
                    'sidecars\broker\ui\theme.js',
                    'sidecars\broker\ui\twoClick.js',
                    'sidecars\broker\ui\api.js',
                    'shared\ps\PsPrimitives.ps1'
                ) `
                -VerifySourceBundleParity `
                -ExtraChecks {
                    param($s)
                    foreach ($pngRel in @('assets\modal-dark.png', 'assets\modal-light.png', 'assets\panel-dark.png', 'assets\panel-light.png')) {
                        if (-not (Test-Path -LiteralPath (Join-Path $s.UnpackedDir $pngRel) -PathType Leaf)) {
                            throw "Release zip missing required PNG screenshot: $pngRel"
                        }
                    }

                    $realCopyDir = Join-Path $tempRoot 'rel_real_copy'
                    $null = & (Join-Path $RepoRoot 'Register-Plugin.ps1') -PluginRoot $realCopyDir -Force 6>$null
                    $null = Test-PluginRegisteredLayout -PluginRoot $realCopyDir -RequiredRelPaths @(
                        'plugin.json',
                        'LICENSE',
                        'README.md',
                        'assets\modal-dark.png',
                        'assets\modal-light.png',
                        'assets\panel-dark.png',
                        'assets\panel-light.png',
                        'docs\IPC.md',
                        'docs\ipc-requests.v2.schema.json',
                        'shared\ui\themeTokens.css',
                        'shared\ui\components.css',
                        'shared\ui\toast.js'
                    ) -ForbiddenRelPaths @('docs\ipc-requests.v1.schema.json', 'scripts', 'DEVELOPMENT.md', 'SLoC.md', 'sloc.config.json', 'TODO.md', 'shared\.git', 'shared\test', 'shared\tests', 'sidecars\broker\ui\twoClick.js', 'sidecars\broker\ui\api.js') -ThrowOnFailure

                    $docsGate = Join-Path $RepoRoot 'shared\test\Invoke-RepoEncodingAndDocsCheck.ps1'
                    $linkRes = Invoke-Child -PsFile $docsGate -PsArgs @('-RepoRoot', $realCopyDir, '-CheckRelativeLinksOnly', '-Quiet') -TimeoutMs 30000
                    if ($linkRes.ExitCode -ne 0) {
                        throw "Invoke-RepoEncodingAndDocsCheck -CheckRelativeLinksOnly failed for '$realCopyDir' (exit=$($linkRes.ExitCode)): $($linkRes.Stdout) $($linkRes.Stderr)"
                    }
                }
        }
        finally {
            [Environment]::SetEnvironmentVariable('AGY_NODE_PATH', $prevNodeEnv, 'Process')
        }
        "Built $($smoke.ZipPath), verified SHA256SUMS.txt + unpacked layout (incl. shared\ps\PsPrimitives.ps1), real copy-mode + isolated Register-Plugin -PluginRoot passed, and relative links verified"
    }

    Invoke-TestCase -Id 'A2-T1-09' -Name 'Multi-file helper/*.cs <sha16> hash parity across Node (helperProc.mjs), PS (broker_helper.ps1), and Installer (Install-ElevationRunner.ps1)' -Body {
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        . $installerPath
        $helperProcUrl = ([System.Uri]::new((Join-Path $RepoRoot 'sidecars\broker\helperProc.mjs'))).AbsoluteUri
        $nodeProbe = @"
import { computeHelperSourceSha16 } from '$helperProcUrl';
process.stdout.write(computeHelperSourceSha16($(($helperCsDir | ConvertTo-Json))));
"@
        $nodeProbeFile = Join-Path $tempRoot 'hash_parity.mjs'
        [System.IO.File]::WriteAllText($nodeProbeFile, $nodeProbe, $Utf8NoBom)
        $nr = Invoke-NodeScript -Context $ctx -ArgumentList @($nodeProbeFile) -TimeoutMs 15000
        $nodeSha16 = $nr.Stdout.Trim()
        if ($nr.ExitCode -ne 0 -or $nodeSha16 -notmatch '^[0-9a-f]{16}$') {
            throw "Node computeHelperSourceSha16 failed: exit=$($nr.ExitCode) out=$nodeSha16 err=$($nr.Stderr)"
        }

        $sharedDllDir = Get-SharedHelperCacheDir -Context $ctx
        $psCache = Join-Path $tempRoot 'parity_ps_cache'
        New-Item -ItemType Directory -Path $psCache -Force | Out-Null
        Get-ChildItem -LiteralPath $sharedDllDir -Filter 'AgentElevation.Helper.*.dll' -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $psCache -Force
        }
        $psBuild = Build-BrokerHelperCache -CacheDir $psCache -HelperDir $helperCsDir
        if (-not $psBuild.ok -or $psBuild.sha16 -cne $nodeSha16) {
            throw "PS/Node helper sha16 mismatch: PS=$($psBuild.sha16) Node=$nodeSha16"
        }

        $sharedExe = Get-SharedHelperExe -Context $ctx
        $instDir = Join-Path $tempRoot 'parity_inst_dest'
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($ctx.CurrentUserSid)
        Install-HardenedDirectory -Path $instDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        Copy-Item -LiteralPath $sharedExe -Destination $instDir -Force
        $instRes = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
        $exeName = Split-Path -Leaf $instRes.ExePath
        if ($exeName -cne "AgentElevation.Helper.$nodeSha16.exe") {
            throw "Installer EXE name mismatch: expected AgentElevation.Helper.$nodeSha16.exe, got $exeName"
        }
        "Exact 3-way multi-file <sha16> parity across Node, PS, and Installer: $nodeSha16"
    }

    Invoke-RegisteredTestCases -Salt 'Test-Packaging'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-Packaging.ps1' -JsonReport $JsonReport)
