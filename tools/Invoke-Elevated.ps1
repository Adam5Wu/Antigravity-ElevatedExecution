#Requires -Version 5.1
<#
.SYNOPSIS
    Validating CLI client for the elevated-exec Antigravity sidecar broker.

.DESCRIPTION
    Validates and canonicalizes local paths (no UNC/WebDAV/provider access, allowlisted
    executable types only), then submits elevated PowerShell scripts or native executables
    to the elevated-exec sidecar over authenticated loopback HTTP/SSE, streaming live
    UTF-8 output and emitting a deterministic [elevated-exec] OUTCOME=... EXIT=...
    contract.
#>
[CmdletBinding(DefaultParameterSetName = 'ScriptBlock')]
param(
    [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'ScriptBlock')]
    [scriptblock]$ScriptBlock,

    [Parameter(Mandatory = $true, ParameterSetName = 'ScriptText')]
    [string]$ScriptText,

    [Parameter(Mandatory = $true, ParameterSetName = 'ScriptFile')]
    [string]$ScriptFile,

    [Parameter(Mandatory = $true, ParameterSetName = 'FilePath')]
    [string]$FilePath,

    [Parameter(Mandatory = $false, ParameterSetName = 'ScriptFile')]
    [Parameter(Mandatory = $false, ParameterSetName = 'FilePath')]
    [string[]]$ArgumentList = @(),

    [Parameter(Mandatory = $true)]
    [string]$Reason,

    [Parameter(Mandatory = $false)]
    [string]$WorkDir,

    [Parameter(Mandatory = $false)]
    [ValidateSet('auto', 'utf8', 'oem', 'utf16')]
    [string]$Encoding = 'auto',

    [Parameter(Mandatory = $false)]
    [switch]$NormalWindow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Console]::IsOutputRedirected -and [Console]::OutputEncoding.CodePage -ne 65001) {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
}

function Exit-WithOutcome {
    param(
        [Parameter(Mandatory = $true)][string]$Outcome,
        [Parameter(Mandatory = $true)][int]$ExitCode,
        [string]$Diagnostic = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($Diagnostic)) {
        [Console]::Error.WriteLine($Diagnostic)
    }
    [Console]::Out.WriteLine(("[elevated-exec] OUTCOME={0} EXIT={1}" -f $Outcome, $ExitCode))
    exit $ExitCode
}

function Escape-PsSingleQuoted {
    # Doubles every quote character the PowerShell tokenizer treats as a single quote
    # (ASCII ' plus U+2018..U+201B), so values can never terminate a '...' literal.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '', Justification = 'Helper name preserved for backward-compatible tests')]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value)
}

function ConvertTo-Win32CommandLine {
    # Joins arguments into one CommandLineToArgvW-compatible string (quotes values that are
    # empty or contain whitespace/quotes; doubles backslashes preceding a quote).
    param([string[]]$ArgList = @())
    $parts = foreach ($a in $ArgList) {
        $s = [string]$a
        if ($s.Length -gt 0 -and $s -notmatch '[\s"]') { $s }
        else { '"' + (($s -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
    }
    return (@($parts) -join ' ')
}

function Get-PeSubsystemInfo {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not [System.IO.File]::Exists($Path)) {
        throw "INVALID_ARGS (1206): PE file not found: $Path"
    }
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -lt 64) {
            throw ("INVALID_ARGS (1206): Target binary too small for DOS header ({0} bytes): {1}" -f $fs.Length, $Path)
        }
        $br = New-Object System.IO.BinaryReader($fs)
        $mz = $br.ReadUInt16()
        if ($mz -ne 0x5A4D) {
            throw ("INVALID_ARGS (1206): Invalid DOS signature (0x{0:X4}) in {1}" -f $mz, $Path)
        }
        $fs.Position = 0x3C
        $eLfanew = $br.ReadInt32()
        if ($eLfanew -lt 0 -or ($eLfanew + 94) -gt $fs.Length) {
            throw ("INVALID_ARGS (1206): Invalid PE header offset {0} for {1}" -f $eLfanew, $Path)
        }
        $fs.Position = $eLfanew
        $peSig = $br.ReadUInt32()
        if ($peSig -ne 0x00004550) {
            throw ("INVALID_ARGS (1206): Invalid PE signature (0x{0:X8}) in {1}" -f $peSig, $Path)
        }
        $fs.Position = $eLfanew + 24
        $magic = $br.ReadUInt16()
        if ($magic -ne 0x010B -and $magic -ne 0x020B) {
            throw ("INVALID_ARGS (1206): Unsupported PE OptionalHeader magic (0x{0:X4}) in {1}" -f $magic, $Path)
        }
        $fs.Position = $eLfanew + 92
        return [pscustomobject]@{ Subsystem = $br.ReadUInt16() }
    }
    finally {
        $fs.Dispose()
    }
}

function Test-LocalDriveRoot {
    # $false for Network/Unknown drive types (classifying a drive letter needs no network I/O).
    param([Parameter(Mandatory = $true)][string]$Root)
    $type = (New-Object System.IO.DriveInfo($Root)).DriveType
    return ($type -ne [System.IO.DriveType]::Network -and $type -ne [System.IO.DriveType]::Unknown)
}

function Resolve-LocalFsPath {
    # The ONE validated resolver for -FilePath (qualified), -ScriptFile and -WorkDir. Security ordering: every
    # pure-string rejection (URI scheme, UNC/device, network drive letter, non-local CWD for relative input)
    # runs BEFORE any filesystem call, so UNC/WebDAV paths are never touched (no NTLM leakage).
    # Returns the resolved FileSystem ProviderPath of an existing Leaf (file) or Container (directory).
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
        [Parameter(Mandatory = $true)][string]$ParamName,
        [Parameter(Mandatory = $true)][ValidateSet('Leaf', 'Container')][string]$Kind
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "INVALID_ARGS (1206): $ParamName must not be empty or whitespace."
    }
    if ($Path -match '^[a-zA-Z][a-zA-Z0-9+.-]*://' -or ($Path -match '^[a-zA-Z][a-zA-Z0-9+.-]+:' -and $Path -notmatch '^[a-zA-Z]:') -or $Path.Contains('::')) {
        throw "INVALID_ARGS (1206): URI schemes are not allowed in ${ParamName}: $Path"
    }
    if ($Path -match '^\s*[\\/]{2}' -or $Path -match '^\s*\\\?\?\\') {
        throw "INVALID_ARGS (1206): UNC and device paths are not allowed in ${ParamName}: $Path"
    }
    $trimmedPath = $Path.Trim()
    if (($trimmedPath -match '^[A-Za-z]:' -and $trimmedPath.Substring(2).Contains(':')) -or ($trimmedPath -notmatch '^[A-Za-z]:' -and $trimmedPath.Contains(':'))) {
        throw "INVALID_ARGS (1206): Alternate data stream or colon is not allowed in ${ParamName}: $Path"
    }
    if ($Path -match '^\s*([A-Za-z]):' -and -not (Test-LocalDriveRoot ($Matches[1].ToUpperInvariant() + ':\'))) {
        throw "INVALID_ARGS (1206): Network or unknown drive paths are not allowed in ${ParamName}: $Path"
    }
    if ($Path -notmatch '^\s*[A-Za-z]:[\\/]') {
        # Relative input resolves against the current location, which must itself be a local drive directory.
        $loc = Get-Location
        $cwd = [string]$loc.ProviderPath
        if ($loc.Provider.Name -ne 'FileSystem' -or $cwd -notmatch '^[A-Za-z]:\\' -or -not (Test-LocalDriveRoot ([System.IO.Path]::GetPathRoot($cwd)))) {
            throw "INVALID_ARGS (1206): Current working directory must be a local drive directory to resolve relative path in ${ParamName}: $Path"
        }
    }

    $resolvedItem = Resolve-Path -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $resolvedItem) {
        if ($Kind -eq 'Container') { throw "INVALID_ARGS (1206): $ParamName does not exist or is not a directory: $Path" }
        throw "INVALID_ARGS (1206): $ParamName file not found: $Path"
    }
    if ($resolvedItem.Provider.Name -ne 'FileSystem') {
        throw "INVALID_ARGS (1206): Non-filesystem path is not allowed in ${ParamName}: $Path"
    }
    $resolved = $resolvedItem.ProviderPath
    if ($resolved -notmatch '^[A-Za-z]:\\' -or $resolved.Substring(2).Contains(':') -or -not (Test-LocalDriveRoot ([System.IO.Path]::GetPathRoot($resolved)))) {
        throw "INVALID_ARGS (1206): Resolved path must be on a local drive in ${ParamName}: $resolved"
    }

    if ($Kind -eq 'Container') {
        if (-not [System.IO.Directory]::Exists($resolved)) {
            throw "INVALID_ARGS (1206): $ParamName does not exist or is not a directory: $Path"
        }
    } elseif ([System.IO.Directory]::Exists($resolved)) {
        throw "INVALID_ARGS (1206): Directory path is not allowed in ${ParamName}: $Path"
    } elseif (-not [System.IO.File]::Exists($resolved)) {
        throw "INVALID_ARGS (1206): $ParamName file not found: $Path"
    }
    return $resolved
}

function Resolve-AllowedElevatedTarget {
    param([Parameter(Mandatory = $true)][string]$TargetPath)

    if ($TargetPath -imatch '\.ps1$') {
        throw "INVALID_ARGS (1206): PowerShell scripts (.ps1) must use -ScriptFile instead of -FilePath: $TargetPath"
    }

    $allowedExts = @('.exe', '.com', '.msc', '.cpl', '.msi')

    if ($TargetPath.Contains('\') -or $TargetPath.Contains('/') -or ($TargetPath -match '^\s*[A-Za-z]:')) {
        $resolved = Resolve-LocalFsPath -Path $TargetPath -ParamName '-FilePath' -Kind Leaf
    }
    else {
        # Unqualified names resolve ONLY against System32 and the HKLM PATH - NEVER WorkDir or cwd - and only
        # with allowlisted extensions (a .bat/.vbs earlier in PATH can never shadow a later .exe).
        if ([string]::IsNullOrWhiteSpace($TargetPath) -or $TargetPath.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
            throw "INVALID_ARGS (1206): Invalid unqualified target name: '$TargetPath'."
        }
        $hklmEnvKey = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $searchDirs = @([System.Environment]::SystemDirectory) + ([string][Microsoft.Win32.Registry]::GetValue($hklmEnvKey, 'Path', '')).Split(';')

        $ext = [System.IO.Path]::GetExtension($TargetPath)
        if ($ext) {
            if ($allowedExts -notcontains $ext.ToLowerInvariant()) {
                throw ("INVALID_ARGS (1206): Disallowed extension '{0}' (allowed: {1}): {2}" -f $ext.ToLowerInvariant(), ($allowedExts -join ', '), $TargetPath)
            }
            $probeNames = @($TargetPath)
        }
        else {
            # HKLM PATHEXT order first (.COM before .EXE), then any remaining allowlisted extensions.
            $pathExt = @(([string][Microsoft.Win32.Registry]::GetValue($hklmEnvKey, 'PATHEXT', '')).ToLowerInvariant().Split(';') | Where-Object { $allowedExts -contains $_ })
            $probeNames = @(($pathExt + $allowedExts) | Select-Object -Unique | ForEach-Object { $TargetPath + $_ })
        }

        $resolved = $null
        $localRoots = @{}
        foreach ($dir in $searchDirs) {
            $dir = $dir.Trim()
            if ($dir -notmatch '^[A-Za-z]:\\') { continue }
            $root = $dir.Substring(0, 3).ToUpperInvariant()
            if (-not $localRoots.ContainsKey($root)) { $localRoots[$root] = Test-LocalDriveRoot $root }
            if (-not $localRoots[$root] -or -not [System.IO.Directory]::Exists($dir)) { continue }
            foreach ($name in $probeNames) {
                $candidate = [System.IO.Path]::Combine($dir, $name)
                if ([System.IO.File]::Exists($candidate)) {
                    $resolved = (Resolve-Path -LiteralPath $candidate).ProviderPath
                    break
                }
            }
            if ($resolved) { break }
        }
        if (-not $resolved) {
            throw "INVALID_ARGS (1206): Unqualified target '$TargetPath' not found in System32 or HKLM PATH."
        }
    }

    $ext = [System.IO.Path]::GetExtension($resolved).ToLowerInvariant()
    if ($allowedExts -notcontains $ext) {
        throw ("INVALID_ARGS (1206): Disallowed extension '{0}' (allowed: {1}): {2}" -f $ext, ($allowedExts -join ', '), $resolved)
    }

    $subsystemTag = switch ($ext) {
        '.msc' { 'MSC' }
        '.cpl' { 'CPL' }
        '.msi' { 'MSI' }
        default {
            $pe = Get-PeSubsystemInfo -Path $resolved
            if ($pe.Subsystem -eq 3) { 'CUI' }
            elseif ($pe.Subsystem -eq 2) { 'GUI' }
            else { throw ("INVALID_ARGS (1206): Unsupported PE subsystem ({0}) on {1}" -f $pe.Subsystem, $resolved) }
        }
    }

    # Only report a signer for a cryptographically valid signature; a tampered binary
    # (HashMismatch / NotTrusted) must never display its original publisher.
    $publisher = 'Unsigned'
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $resolved
        if ($sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid -and $sig.SignerCertificate) {
            $publisher = [string]$sig.SignerCertificate.Subject
        }
        elseif ($sig.Status -ne [System.Management.Automation.SignatureStatus]::NotSigned) {
            $publisher = "Untrusted signature ($($sig.Status))"
        }
    }
    catch { }

    return [ordered]@{
        originalPath  = $TargetPath
        canonicalPath = $resolved
        extension     = $ext
        subsystem     = $subsystemTag
        publisher     = $publisher
    }
}
function New-ElevatedWrapperScript {
    param(
        [Parameter(Mandatory = $true)]$TargetMeta,
        [string[]]$ArgList = @()
    )
    $qPath = Escape-PsSingleQuoted $TargetMeta.canonicalPath
    switch ($TargetMeta.subsystem) {
        'CUI' {
            if ($ArgList -and $ArgList.Count -gt 0) {
                $argTokens = ($ArgList | ForEach-Object { "'" + (Escape-PsSingleQuoted $_) + "'" }) -join ' '
                return "& '$qPath' $argTokens`r`nexit `$LASTEXITCODE"
            }
            return "& '$qPath'`r`nexit `$LASTEXITCODE"
        }
        { $_ -in @('GUI', 'MSC', 'CPL', 'MSI') } {
            # Start-Process joins -ArgumentList items with bare spaces, so pass ONE pre-quoted
            # Win32 command line string to preserve arguments containing spaces or quotes.
            $exe = $TargetMeta.canonicalPath
            $argv = @($ArgList)
            if ($TargetMeta.subsystem -eq 'MSI') {
                $exe = Join-Path ([System.Environment]::SystemDirectory) 'msiexec.exe'
                $argv = @('/i', $TargetMeta.canonicalPath) + $argv
            }
            $qExe = Escape-PsSingleQuoted $exe
            $cmdLine = ConvertTo-Win32CommandLine -ArgList $argv
            if ($cmdLine.Length -gt 0) {
                return "`$p = Start-Process -FilePath '$qExe' -ArgumentList '$(Escape-PsSingleQuoted $cmdLine)' -Wait -PassThru`r`nexit `$p.ExitCode"
            }
            return "`$p = Start-Process -FilePath '$qExe' -Wait -PassThru`r`nexit `$p.ExitCode"
        }
        default {
            throw "INVALID_ARGS (1206): Unsupported subsystem '$($TargetMeta.subsystem)'."
        }
    }
}

function Get-ActiveOemCodePage {
    $oemCp = 0
    try {
        $regVal = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Nls\CodePage', 'OEMCP', $null)
        if ($null -ne $regVal) {
            $parsed = 0
            if ([int]::TryParse(([string]$regVal).Trim(), [ref]$parsed) -and $parsed -gt 0) {
                $null = [System.Text.Encoding]::GetEncoding($parsed)
                $oemCp = $parsed
            }
        }
    }
    catch {
        $oemCp = 0
    }
    if ($oemCp -le 0) {
        $oemCp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
    }
    return $oemCp
}

function Read-ScriptFileStrict {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$EncodingHint
    )
    $resolvedPath = Resolve-LocalFsPath -Path $Path -ParamName '-ScriptFile' -Kind Leaf

    $bytes = [System.IO.File]::ReadAllBytes($resolvedPath)
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)

    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $text = $strictUtf8.GetString($bytes, 3, $bytes.Length - 3)
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $text = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    elseif ($EncodingHint -eq 'utf16') {
        $text = [System.Text.Encoding]::Unicode.GetString($bytes)
    }
    elseif ($EncodingHint -eq 'oem') {
        $oemCp = Get-ActiveOemCodePage
        $text = [System.Text.Encoding]::GetEncoding($oemCp).GetString($bytes)
    }
    else {
        try {
            $text = $strictUtf8.GetString($bytes)
        }
        catch [System.Text.DecoderFallbackException] {
            $oemCp = Get-ActiveOemCodePage
            throw "INVALID_ARGS (1206): -ScriptFile '$resolvedPath' contains invalid UTF-8 bytes (use UTF-8 or pass -Encoding oem for CP$oemCp)."
        }
    }

    if ([string]::IsNullOrWhiteSpace($text)) {
        throw "INVALID_ARGS (1206): -ScriptFile is empty: $resolvedPath"
    }
    return $text
}

function Get-SanitizedSourceMetadata {
    $conversationId = ''
    $stepIndex = 0
    $toolCallId = ''

    $raw = [Environment]::GetEnvironmentVariable('ANTIGRAVITY_SOURCE_METADATA')
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        try {
            $parsed = $raw | ConvertFrom-Json
            if ($parsed) {
                $toolObj = if ($parsed.PSObject.Properties['tool'] -and $parsed.tool) { $parsed.tool } else { $parsed }
                if ($toolObj.PSObject.Properties['conversationId'] -and $null -ne $toolObj.conversationId) {
                    $conversationId = [string]$toolObj.conversationId
                }
                if ($toolObj.PSObject.Properties['stepIndex'] -and $null -ne $toolObj.stepIndex) {
                    $tmpStep = 0
                    if ([int]::TryParse([string]$toolObj.stepIndex, [ref]$tmpStep)) {
                        $stepIndex = $tmpStep
                    }
                }
                if ($toolObj.PSObject.Properties['toolCall'] -and $toolObj.toolCall -and $toolObj.toolCall.PSObject.Properties['id'] -and $null -ne $toolObj.toolCall.id) {
                    $toolCallId = [string]$toolObj.toolCall.id
                }
                elseif ($toolObj.PSObject.Properties['toolCallId'] -and $null -ne $toolObj.toolCallId) {
                    $toolCallId = [string]$toolObj.toolCallId
                }
            }
        }
        catch {
            # Ignore malformed ANTIGRAVITY_SOURCE_METADATA
        }
    }

    if ([string]::IsNullOrWhiteSpace($conversationId)) {
        $envConv = [Environment]::GetEnvironmentVariable('ANTIGRAVITY_CONVERSATION_ID')
        if (-not [string]::IsNullOrWhiteSpace($envConv)) {
            $conversationId = $envConv.Trim()
        }
    }

    return [ordered]@{
        conversationId = $conversationId
        stepIndex      = $stepIndex
        toolCallId     = $toolCallId
    }
}

function Get-BrokerRuntimeInfo {
    $execDataDir = [Environment]::GetEnvironmentVariable('ANTIGRAVITY_EXECUTABLE_DATA_DIR')
    if (-not [string]::IsNullOrWhiteSpace($execDataDir)) {
        $runtimePath = Join-Path $execDataDir 'runtime.json'
    }
    else {
        $appDataDir = [Environment]::GetEnvironmentVariable('ANTIGRAVITY_APP_DATA_DIR')
        if ([string]::IsNullOrWhiteSpace($appDataDir)) {
            $appDataDir = Join-Path $HOME '.gemini\antigravity'
        }
        $runtimePath = Join-Path $appDataDir 'sidecar_data\elevated-exec\broker\data\runtime.json'
    }

    if (-not (Test-Path -LiteralPath $runtimePath -PathType Leaf)) {
        return $null
    }

    try {
        $raw = [System.IO.File]::ReadAllText($runtimePath, (New-Object System.Text.UTF8Encoding($false, $true)))
        $rt = $raw | ConvertFrom-Json
        if (-not $rt) { return $null }
        $port = 0
        $brokerPid = 0
        if (-not $rt.PSObject.Properties['port'] -or -not [int]::TryParse([string]$rt.port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
            return $null
        }
        if (-not $rt.PSObject.Properties['token'] -or [string]::IsNullOrWhiteSpace([string]$rt.token)) {
            return $null
        }
        if (-not $rt.PSObject.Properties['pid'] -or -not [int]::TryParse([string]$rt.pid, [ref]$brokerPid) -or $brokerPid -le 0) {
            return $null
        }
        $proc = Get-Process -Id $brokerPid -ErrorAction SilentlyContinue
        if (-not $proc) {
            return $null
        }
        return [pscustomobject]@{
            Port  = $port
            Token = [string]$rt.token
            Pid   = $brokerPid
        }
    }
    catch {
        return $null
    }
}

# --- 1. Validate arguments & build request payload ---
$mode = $PSCmdlet.ParameterSetName
$scriptBody = ''
$payloadArgs = [string[]]@()
$targetMeta = $null
$resolvedWorkDir = ''

try {
    if ([string]::IsNullOrWhiteSpace($Reason)) {
        throw 'INVALID_ARGS (1206): -Reason must not be empty or whitespace.'
    }

    if ($PSBoundParameters.ContainsKey('WorkDir')) {
        $resolvedWorkDir = Resolve-LocalFsPath -Path $WorkDir -ParamName '-WorkDir' -Kind Container
    }
    else {
        $resolvedWorkDir = Resolve-LocalFsPath -Path '.' -ParamName '-WorkDir' -Kind Container
    }
    switch ($mode) {
        'ScriptBlock' {
            $scriptBody = $ScriptBlock.ToString()
            if ([string]::IsNullOrWhiteSpace($scriptBody)) {
                throw 'INVALID_ARGS (1206): -ScriptBlock must not be empty.'
            }
        }
        'ScriptText' {
            $scriptBody = $ScriptText
            if ([string]::IsNullOrWhiteSpace($scriptBody)) {
                throw 'INVALID_ARGS (1206): -ScriptText must not be empty or whitespace.'
            }
        }
        'ScriptFile' {
            $resolvedScriptFile = Resolve-LocalFsPath -Path $ScriptFile -ParamName '-ScriptFile' -Kind Leaf
            $scriptExt = [System.IO.Path]::GetExtension($resolvedScriptFile).ToLowerInvariant()
            if ($scriptExt -ne '.ps1') {
                throw "INVALID_ARGS (1206): -ScriptFile requires a .ps1 script file (got '$scriptExt'): $resolvedScriptFile"
            }
            if ($Encoding -eq 'oem') {
                throw "INVALID_ARGS (1206): -Encoding oem is not allowed with -ScriptFile (save the script as UTF-8 or UTF-16): $resolvedScriptFile"
            }
            $scriptBody = Read-ScriptFileStrict -Path $resolvedScriptFile -EncodingHint $Encoding
            $payloadArgs = [string[]]$ArgumentList
            $targetMeta = [ordered]@{
                originalPath  = $ScriptFile
                canonicalPath = $resolvedScriptFile
                extension     = $scriptExt
                subsystem     = 'PS1'
            }
        }
        'FilePath' {
            $targetMeta = Resolve-AllowedElevatedTarget -TargetPath $FilePath
            $payloadArgs = [string[]]$ArgumentList
        }
        default {
            throw "INVALID_ARGS (1206): Unknown parameter set '$mode'."
        }
    }
}
catch {
    Exit-WithOutcome -Outcome 'INVALID_ARGS' -ExitCode 1206 -Diagnostic $_.Exception.Message
}

# --- 2. Locate and verify live sidecar broker ---
$runtime = Get-BrokerRuntimeInfo
if ($null -eq $runtime) {
    Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic 'SIDECAR_UNAVAILABLE (1203): elevated-exec sidecar broker is not running or runtime.json is unavailable.'
}

# --- 3. Serialize payload & POST over .NET 4.8 HttpWebRequest ---
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
# One reusable serializer for SSE events and HTTP error bodies: far cheaper than ConvertFrom-Json per event.
Add-Type -AssemblyName System.Web.Extensions
$sseSerializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$sseSerializer.MaxJsonLength = [int]::MaxValue
$sourceMeta = Get-SanitizedSourceMetadata

$payload = [ordered]@{
    protocolVersion = 2
    mode            = $mode
    callerPlugin    = 'elevated-exec'
    reason          = $Reason
}
if ($mode -ne 'FilePath') {
    $payload['script'] = $scriptBody
}
$payload['args'] = @($payloadArgs)
$payload['workDir'] = $resolvedWorkDir
$payload['encoding'] = $Encoding
$payload['normalWindow'] = [bool]$NormalWindow
$payload['targetMeta'] = $targetMeta
$payload['sourceMeta'] = $sourceMeta

$jsonBody = $payload | ConvertTo-Json -Depth 6 -Compress
$bodyBytes = $utf8NoBom.GetBytes($jsonBody)

$url = "http://127.0.0.1:$($runtime.Port)/ipc/requests"
$req = [System.Net.HttpWebRequest]::Create($url)
$req.Method = 'POST'
$req.ContentType = 'application/json; charset=utf-8'
$req.Accept = 'text/event-stream'
$req.Headers.Add('Authorization', "Bearer $($runtime.Token)")
$req.Proxy = $null
$req.ServicePoint.Expect100Continue = $false
# Response headers arrive after the synchronous pre-flight (hard limit 8 s); once streaming,
# the broker sends an SSE keepalive every 15 s, so a 60 s read stall means a wedged broker.
$req.Timeout = 120000
$req.ReadWriteTimeout = 60000
$req.ContentLength = $bodyBytes.Length

$resp = $null
try {
    $reqStream = $req.GetRequestStream()
    try {
        $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
    }
    finally {
        $reqStream.Close()
    }
    $resp = $req.GetResponse()
}
catch [System.Net.WebException] {
    $webEx = $_.Exception
    if ($null -eq $webEx.Response) {
        Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic ("SIDECAR_UNAVAILABLE (1203): Failed to connect to elevated-exec broker: {0}" -f $webEx.Message)
    }

    $errResp = [System.Net.HttpWebResponse]$webEx.Response
    $statusCode = [int]$errResp.StatusCode
    $errBody = ''
    try {
        $errReader = New-Object System.IO.StreamReader($errResp.GetResponseStream(), $utf8NoBom)
        try { $errBody = $errReader.ReadToEnd() } finally { $errReader.Dispose() }
    }
    catch { }
    finally { $errResp.Close() }

    # The broker answers 400/409/413 with {outcome, exitCode, message}: use it verbatim when present.
    # Otherwise map by status: 401 -> 1203, other 4xx -> 1206, anything else -> 1203.
    $errJson = $null
    try { $errJson = $sseSerializer.DeserializeObject($errBody) } catch { }
    if ($errJson -is [System.Collections.Generic.Dictionary[string, object]] -and $errJson.ContainsKey('outcome') -and $errJson.ContainsKey('exitCode')) {
        $msg = if ($errJson.ContainsKey('message') -and $errJson['message']) { [string]$errJson['message'] } else { '' }
        Exit-WithOutcome -Outcome ([string]$errJson['outcome']) -ExitCode ([int]$errJson['exitCode']) -Diagnostic $msg
    }
    if ($statusCode -eq 401) {
        Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic 'SIDECAR_UNAVAILABLE (1203): Broker rejected bearer token (HTTP 401).'
    }
    if ($statusCode -ge 400 -and $statusCode -lt 500) {
        $msg = if ($errJson -is [System.Collections.Generic.Dictionary[string, object]] -and $errJson.ContainsKey('message') -and $errJson['message']) { [string]$errJson['message'] } else { $errBody }
        Exit-WithOutcome -Outcome 'INVALID_ARGS' -ExitCode 1206 -Diagnostic $msg
    }
    Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic ("SIDECAR_UNAVAILABLE (1203): Unexpected broker HTTP {0}: {1}" -f $statusCode, $errBody)
}
catch {
    Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic ("SIDECAR_UNAVAILABLE (1203): IPC request error: {0}" -f $_.Exception.Message)
}

# --- 4. Stream SSE events line-by-line ---
$finalOutcome = $null
$finalExitCode = $null
$finalMessage = ''

try {
    $respStream = $resp.GetResponseStream()
    $sr = New-Object System.IO.StreamReader($respStream, $utf8NoBom)
    try {
        $currentEvent = ''
        $dataLines = New-Object 'System.Collections.Generic.List[string]'

        while ($true) {
            $line = $sr.ReadLine()
            $atEof = ($null -eq $line)
            if ($atEof -or $line -eq '') {
                # Event boundary (or EOF flush): dispatch inline.
                if ($dataLines.Count -gt 0) {
                    $evtName = if ($currentEvent) { $currentEvent } else { 'message' }
                    $evtData = if ($dataLines.Count -eq 1) { $dataLines[0] } else { $dataLines -join "`n" }
                    $currentEvent = ''
                    $dataLines.Clear()

                    $evt = $null
                    if (-not [string]::IsNullOrWhiteSpace($evtData)) {
                        try { $evt = $sseSerializer.DeserializeObject($evtData) } catch { $evt = $null }
                    }
                    if ($evt -is [System.Collections.Generic.Dictionary[string,object]]) {
                        switch ($evtName) {
                            'pending' {
                                $reqId = if ($evt.ContainsKey('requestId')) { [string]$evt['requestId'] } else { '' }
                                [Console]::Out.WriteLine("ELEVATION_PENDING: $reqId")
                            }
                            'stdout' {
                                if ($evt.ContainsKey('text') -and $null -ne $evt['text']) {
                                    $txt = [string]$evt['text']
                                    if ($txt.Length -gt 0) { [Console]::Out.Write($txt) }
                                }
                            }
                            'stderr' {
                                if ($evt.ContainsKey('text') -and $null -ne $evt['text']) {
                                    $txt = [string]$evt['text']
                                    if ($txt.Length -gt 0) { [Console]::Error.Write($txt) }
                                }
                            }
                            'outcome' {
                                if ($evt.ContainsKey('outcome') -and $null -ne $evt['outcome']) {
                                    $finalOutcome = [string]$evt['outcome']
                                }
                                if ($evt.ContainsKey('exitCode') -and $null -ne $evt['exitCode']) {
                                    $finalExitCode = [int]$evt['exitCode']
                                }
                                if ($evt.ContainsKey('message') -and $null -ne $evt['message']) {
                                    $finalMessage = [string]$evt['message']
                                }
                            }
                        }
                    }
                }
                if ($atEof) { break }
                continue
            }
            if ($line.StartsWith(':')) {
                continue
            }
            if ($line.StartsWith('event:')) {
                $currentEvent = $line.Substring(6).Trim()
            }
            elseif ($line.StartsWith('data:')) {
                $val = $line.Substring(5)
                if ($val.StartsWith(' ')) {
                    $val = $val.Substring(1)
                }
                $dataLines.Add($val)
            }
        }
    }
    finally {
        $sr.Dispose()
    }
}
catch {
    if ($null -eq $finalOutcome -or $null -eq $finalExitCode) {
        Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic ("SIDECAR_UNAVAILABLE (1203): SSE stream interrupted: {0}" -f $_.Exception.Message)
    }
}
finally {
    if ($null -ne $resp) {
        $resp.Close()
    }
}
if ($null -ne $finalOutcome -and $null -ne $finalExitCode) {
    $diag = ''
    if ($finalOutcome -ne 'COMPLETED' -and $finalExitCode -ne 0 -and -not [string]::IsNullOrWhiteSpace($finalMessage)) {
        $diag = $finalMessage
    }
    Exit-WithOutcome -Outcome $finalOutcome -ExitCode $finalExitCode -Diagnostic $diag
}

Exit-WithOutcome -Outcome 'SIDECAR_UNAVAILABLE' -ExitCode 1203 -Diagnostic 'SIDECAR_UNAVAILABLE (1203): SSE stream ended without an outcome event.'
