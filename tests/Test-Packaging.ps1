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

. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    Invoke-TestCase -Id 'A2-T1-08' -Name 'Register-Plugin uses Mirror-PluginFiles, bundles ui/*.js + shared/, drops stale files, merges sidecar.json, and -LinkSource clears broker copies' -Body {
        $fakeSrc = Join-Path $tempRoot 'reg_src'
        $files = [ordered]@{
            'plugin.json' = '{"name":"x"}'; 'README.md' = 'r'; 'LICENSE' = 'l'; 'assets\logo.svg' = '<svg/>'; 'assets\shot.png' = 'png'
            'docs\ARCHITECTURE.md' = '# arch'; 'docs\SECURITY.md' = '# sec'; 'docs\IPC.md' = '# ipc'; 'docs\ipc-requests.v2.schema.json' = '{}'
            'tools\Invoke-Elevated.ps1' = '#cli'; 'skills\elevated-execution\SKILL.md' = 's'; 'scripts\screenshots\capture-screenshots.mjs' = 's'
            'sidecars\broker\package.json' = '{}'; 'sidecars\broker\main.mjs' = 'm'; 'sidecars\broker\extra_module.mjs' = 'e'
            'sidecars\broker\broker_helper.ps1' = 'h'; 'sidecars\broker\helper_hash.ps1' = '#hh'; 'sidecars\broker\helper\Program.cs' = 'c'; 'sidecars\broker\helper\BrokerEngine.cs' = 'e'
            'sidecars\broker\index.html' = 'i'; 'sidecars\broker\styles.css' = 'c'; 'sidecars\broker\app.js' = 'a'; 'sidecars\broker\ui\twoClick.js' = 'u'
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
        $null = Assert-Throws { & $fakeReg -PluginDir $unsafeDest 6>$null } -Pattern 'Force' -Because 'Register-Plugin safety guard'

        $dest = Join-Path $tempRoot 'reg_dest'
        foreach ($stale in @('sidecars\broker\old_module.mjs', 'assets\old-screenshot.png', 'docs\old_doc.md', 'tools\gone.ps1', 'sidecars\broker\ui\old.js')) {
            $p = Join-Path $dest $stale
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, 'stale', $Utf8NoBom)
        }

        $null = & $fakeReg -PluginDir $dest -Force 6>$null
        foreach ($rel in @('plugin.json', 'README.md', 'LICENSE', 'assets\logo.svg', 'docs\ARCHITECTURE.md', 'docs\SECURITY.md', 'docs\IPC.md', 'docs\ipc-requests.v2.schema.json', 'tools\Invoke-Elevated.ps1', 'skills\elevated-execution\SKILL.md', 'sidecars\broker\main.mjs', 'sidecars\broker\extra_module.mjs', 'sidecars\broker\helper_hash.ps1', 'sidecars\broker\helper\Program.cs', 'sidecars\broker\helper\BrokerEngine.cs', 'sidecars\broker\app.js', 'sidecars\broker\ui\twoClick.js', 'shared\js\classicUiBundle.mjs', 'shared\js\dataDir.mjs', 'shared\js\fsAtomic.mjs', 'shared\js\sidecarBootstrap.mjs', 'shared\ui\sidecarClient.js', 'shared\ui\themeSync.js', 'shared\ui\themeTokens.css', 'shared\ui\twoClickArm.js')) {
            if (-not (Test-Path -LiteralPath (Join-Path $dest $rel) -PathType Leaf)) { throw "Bundle missing $rel" }
        }
        foreach ($rel in @('assets\shot.png', 'assets\old-screenshot.png', 'docs\old_doc.md', 'docs\ipc-requests.v1.schema.json', 'scripts', 'sidecars\broker\old_module.mjs', 'tools\gone.ps1', 'sidecars\broker\ui\old.js', 'sidecars\broker\ui\theme.js', 'shared\test')) {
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
        $null = & $fakeReg -PluginDir $dest -Force 6>$null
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
        'Verified Mirror-PluginFiles bundle, -Force safety guard, ui/*.js + shared/ inclusion, logo-only assets, stale removal, sidecar.json merge, -LinkSource cleanup, and -LinkSource -> standalone round-trip'
    }

    Invoke-TestCase -Id 'A2-REPO-02' -Name 'Build-PluginRelease builds standalone zip + SHA256SUMS.txt and unpacks cleanly for isolated Register-Plugin' -Body {
        . (Join-Path $RepoRoot 'shared\ps\Mirror-PluginFiles.ps1')
        $plugin = [System.IO.File]::ReadAllText((Join-Path $RepoRoot 'plugin.json'), $Utf8Strict) | ConvertFrom-Json
        $pluginId = if ($plugin.PSObject.Properties['id'] -and -not [string]::IsNullOrWhiteSpace([string]$plugin.id)) { [string]$plugin.id } else { [string]$plugin.name }
        $tagName = 'v' + [string]$plugin.version
        $distOut = Join-Path $tempRoot 'rel_dist'
        $buildScript = Join-Path $RepoRoot 'shared\ps\Build-PluginRelease.ps1'
        $null = & $buildScript -RepoRoot $RepoRoot -TagName $tagName -OutputDir $distOut 6>$null

        $zipPath = Join-Path $distOut "$pluginId-$tagName.zip"
        $sumsPath = Join-Path $distOut 'SHA256SUMS.txt'
        if (-not (Test-Path -LiteralPath $zipPath -PathType Leaf) -or -not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
            throw "Release builder did not emit expected zip or SHA256SUMS.txt in $distOut"
        }
        $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $zipLeaf = [System.IO.Path]::GetFileName($zipPath)
        $expectedSumLine = "$zipHash  $zipLeaf"
        $sumLines = @([System.IO.File]::ReadAllText($sumsPath, $Utf8Strict) -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($sumLines -notcontains $expectedSumLine) {
            throw "SHA256SUMS.txt mismatch for ${zipLeaf}: expected '$expectedSumLine', got [$($sumLines -join '; ')]"
        }

        $unpackedDir = Join-Path $tempRoot 'rel_unpacked'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $unpackedDir)
        if (Test-Path -LiteralPath (Join-Path $unpackedDir '.git')) { throw 'Release zip must not contain .git' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'tests')) { throw 'Release zip must not contain tests/' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'scripts')) { throw 'Release zip must not contain scripts/' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'TODO.md')) { throw 'Release zip must not contain TODO.md' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'SLoC.md')) { throw 'Release zip must not contain SLoC.md' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'sloc.config.json')) { throw 'Release zip must not contain sloc.config.json' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'docs\ipc-requests.v1.schema.json')) { throw 'Release zip must not contain docs\ipc-requests.v1.schema.json' }
        if (Test-Path -LiteralPath (Join-Path $unpackedDir 'shared\test')) { throw 'Release zip must not contain shared\test' }
        if (-not (Test-Path -LiteralPath (Join-Path $unpackedDir 'shared\ps\Mirror-PluginFiles.ps1') -PathType Leaf)) {
            throw 'Release zip missing flattened shared\ps\Mirror-PluginFiles.ps1'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $unpackedDir 'shared\ui\themeTokens.css') -PathType Leaf)) {
            throw 'Release zip missing flattened shared\ui\themeTokens.css'
        }
        $pngs = @(Get-ChildItem -LiteralPath $unpackedDir -Filter '*.png' -Recurse -File)
        if ($pngs.Count -gt 0) { throw "Release zip unexpectedly included PNG screenshots: $($pngs[0].FullName)" }

        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) {
            throw "Node/agy-node missing: $($ctx.AgyNodePath)"
        }
        $smokeMjs = Join-Path $tempRoot 'unpacked_smoke.mjs'
        $smokeCode = @'
import { pathToFileURL } from 'node:url';
const [mainPath, bundleModPath, appJsPath, brokerDir, sharedUiDir] = process.argv.slice(2);
const mainMod = await import(pathToFileURL(mainPath).href);
if (typeof mainMod.startBroker !== 'function') {
  throw new Error('Unpacked main.mjs missing startBroker export');
}
const { buildClassicUiBundle } = await import(pathToFileURL(bundleModPath).href);
const bundle = buildClassicUiBundle({ entryPath: appJsPath, allowedRoots: [brokerDir, sharedUiDir] });
if (!bundle || typeof bundle.code !== 'string' || bundle.code.length < 100 || !/^[0-9a-f]{12}$/.test(bundle.hash)) {
  throw new Error('Classic UI bundle smoke check failed');
}
process.stdout.write(`UNPACKED_OK:${bundle.hash}:${bundle.files.length}`);
'@
        [System.IO.File]::WriteAllText($smokeMjs, $smokeCode, $Utf8NoBom)
        $smokeArgs = @(
            $smokeMjs,
            (Join-Path $unpackedDir 'sidecars\broker\main.mjs'),
            (Join-Path $unpackedDir 'shared\js\classicUiBundle.mjs'),
            (Join-Path $unpackedDir 'sidecars\broker\app.js'),
            (Join-Path $unpackedDir 'sidecars\broker'),
            (Join-Path $unpackedDir 'shared\ui')
        )
        $nl = Resolve-NodeLaunchSpec -NodePath $ctx.AgyNodePath
        $smokeEnv = @{}
        foreach ($k in $nl.Env.Keys) { $smokeEnv[$k] = $nl.Env[$k] }
        $smokeEnv['SIDECAR_SDK_LOADER'] = $null
        $smokeEnv['NODE_OPTIONS'] = $null
        $smokeRes = if ($nl.UseCmd) {
            Invoke-Child -FilePath 'cmd.exe' -RawArguments ('/d /c "' + (Join-ArgLine (@($nl.CmdPath) + $smokeArgs)) + '"') -Env $smokeEnv -TimeoutMs 20000
        } else {
            Invoke-Child -FilePath $nl.FilePath -ArgumentList $smokeArgs -Env $smokeEnv -TimeoutMs 20000
        }
        if ($smokeRes.ExitCode -ne 0 -or $smokeRes.Stdout.Trim() -notmatch '^UNPACKED_OK:[0-9a-f]{12}:\d+$') {
            throw "Unpacked main.mjs + classicUiBundle smoke check failed (exit=$($smokeRes.ExitCode)): out=$($smokeRes.Stdout) err=$($smokeRes.Stderr)"
        }

        $realCopyDir = Join-Path $tempRoot 'rel_real_copy'
        $null = & (Join-Path $RepoRoot 'Register-Plugin.ps1') -PluginDir $realCopyDir -Force 6>$null
        $null = Test-PluginRegisteredLayout -PluginRoot $realCopyDir -RequiredRelPaths @(
            'plugin.json',
            'LICENSE',
            'README.md',
            'docs\IPC.md',
            'docs\ipc-requests.v2.schema.json',
            'shared\ui\themeTokens.css'
        ) -ForbiddenRelPaths @('assets\modal-dark.png', 'assets\panel-dark.png', 'docs\ipc-requests.v1.schema.json', 'scripts', 'SLoC.md', 'sloc.config.json', 'TODO.md', 'shared\.git', 'shared\test', 'shared\tests') -ThrowOnFailure

        $isoRegDir = Join-Path $tempRoot 'rel_iso_registered'
        $unpackedReg = Join-Path $unpackedDir 'Register-Plugin.ps1'
        $null = & $unpackedReg -PluginDir $isoRegDir 6>$null
        $null = Test-PluginRegisteredLayout -PluginRoot $isoRegDir -RequiredRelPaths @(
            'plugin.json',
            'LICENSE',
            'README.md',
            'docs\IPC.md',
            'docs\ipc-requests.v2.schema.json',
            'tools\Invoke-Elevated.ps1',
            'sidecars\broker\main.mjs',
            'sidecars\broker\helper_hash.ps1',
            'sidecars\broker\ui\twoClick.js',
            'shared\js\classicUiBundle.mjs',
            'shared\js\dataDir.mjs',
            'shared\js\fsAtomic.mjs',
            'shared\js\sidecarBootstrap.mjs',
            'shared\ui\sidecarClient.js',
            'shared\ui\themeSync.js',
            'shared\ui\themeTokens.css',
            'shared\ui\twoClickArm.js'
        ) -ForbiddenRelPaths @('assets\modal-dark.png', 'assets\panel-dark.png', 'docs\ipc-requests.v1.schema.json', 'scripts', 'sidecars\broker\ui\theme.js', 'SLoC.md', 'sloc.config.json', 'TODO.md', 'shared\.git', 'shared\test', 'shared\tests') -ThrowOnFailure

        $docsGate = Join-Path $RepoRoot 'shared\test\Invoke-RepoEncodingAndDocsCheck.ps1'
        foreach ($docRoot in @($realCopyDir, $unpackedDir, $isoRegDir)) {
            $linkRes = Invoke-Child -PsFile $docsGate -PsArgs @('-RepoRoot', $docRoot, '-CheckRelativeLinksOnly', '-Quiet') -TimeoutMs 30000
            if ($linkRes.ExitCode -ne 0) {
                throw "Invoke-RepoEncodingAndDocsCheck -CheckRelativeLinksOnly failed for '$docRoot' (exit=$($linkRes.ExitCode)): $($linkRes.Stdout) $($linkRes.Stderr)"
            }
        }
        "Built $zipPath, verified SHA256SUMS.txt + unpacked layout, real copy-mode + isolated Register-Plugin -PluginDir passed, and relative links verified"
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
