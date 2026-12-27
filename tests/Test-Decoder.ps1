<#
.SYNOPSIS
Area 4: the runner's real AgentElevation.LineDecoder (CP936 / UTF-8 / UTF-16LE auto-detection,
64 KB cap, idle holdback) and its real JobProcessRunner stream pump on live Windows binaries.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$JsonReport,
    [string]$CacheDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force

$effectiveCacheDir = if (-not [string]::IsNullOrWhiteSpace($CacheDir)) { $CacheDir } else { $env:AE_TEST_CACHE_DIR }
if (-not [string]::IsNullOrWhiteSpace($effectiveCacheDir) -and (Test-Path -LiteralPath $effectiveCacheDir -PathType Container)) {
    $runnerCsBytes = [System.IO.File]::ReadAllBytes((Join-Path $RepoRoot 'runner\RunnerNative.cs'))
    $runnerSha16 = (Get-Sha256Hex $runnerCsBytes).Substring(0, 16)
    $runnerCachedDll = Join-Path $effectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
        try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
    }
}

. (Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1')
Initialize-RunnerNativeTypes

# Test-only frame recorder (a Stream that parses the runner's 5-byte-header frames and
# timestamps them) and a scope that swaps this process's stdin for a delayed-write pipe.
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace AeDecoderTest {
    public sealed class Frame { public long Ms; public int Type; public string Text; }

    public sealed class FrameRecorder : Stream {
        public readonly Stopwatch Clock = Stopwatch.StartNew();
        public readonly List<Frame> Frames = new List<Frame>();
        private readonly List<byte> _pending = new List<byte>();

        public void Mark(string text) { lock (Frames) { Frames.Add(new Frame { Ms = Clock.ElapsedMilliseconds, Type = -1, Text = text }); } }

        public override void Write(byte[] buffer, int offset, int count) {
            lock (Frames) {
                for (int i = 0; i < count; i++) _pending.Add(buffer[offset + i]);
                while (_pending.Count >= 5) {
                    int len = _pending[1] | (_pending[2] << 8) | (_pending[3] << 16) | (_pending[4] << 24);
                    if (_pending.Count < 5 + len) break;
                    byte[] payload = _pending.GetRange(5, len).ToArray();
                    int type = _pending[0];
                    string text = (type == 3 && len == 4) ? BitConverter.ToInt32(payload, 0).ToString() : Encoding.UTF8.GetString(payload);
                    Frames.Add(new Frame { Ms = Clock.ElapsedMilliseconds, Type = type, Text = text });
                    _pending.RemoveRange(0, 5 + len);
                }
            }
        }
        public override void Flush() { }
        public override bool CanRead { get { return false; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override int Read(byte[] b, int o, int c) { throw new NotSupportedException(); }
        public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    // Counts decoder output and drives Feed from native code so the benchmark measures the decoder, not PowerShell.
    public sealed class Counter {
        public long Lines; public long Chars;
        public void On(string s) { Lines++; Chars += s.Length; }
        public static void Pump(Action<byte[], int, int, long> feed, byte[] chunk, int times) {
            for (int i = 0; i < times; i++) feed(chunk, 0, chunk.Length, i);
        }
    }

    public static class StdinScope {
        [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int n);
        [DllImport("kernel32.dll")] private static extern bool SetStdHandle(int n, IntPtr h);

        // Runs action with STD_INPUT replaced by an inheritable pipe; text is written after delayMs (negative skips writer thread).
        public static void Run(Action action, FrameRecorder rec, int delayMs, string text) {
            using (AnonymousPipeServerStream server = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable)) {
                IntPtr old = GetStdHandle(-10);
                SetStdHandle(-10, server.ClientSafePipeHandle.DangerousGetHandle());
                if (delayMs < 0) {
                    try { action(); }
                    finally { SetStdHandle(-10, old); }
                    return;
                }
                using (ManualResetEventSlim cancel = new ManualResetEventSlim(false)) {
                    Thread writer = new Thread(delegate() {
                        if (cancel.Wait(delayMs)) return;
                        rec.Mark("stdin");
                        try { byte[] b = Encoding.ASCII.GetBytes(text); server.Write(b, 0, b.Length); server.Flush(); } catch (IOException) { }
                    });
                    writer.IsBackground = true;
                    writer.Start();
                    try { action(); }
                    finally {
                        SetStdHandle(-10, old);
                        cancel.Set();
                        writer.Join(1000);
                    }
                }
            }
        }
    }
}
'@

$cp936 = [System.Text.Encoding]::GetEncoding(936)
$utf8 = $Utf8NoBom
$utf16le = [System.Text.Encoding]::Unicode
$isCp936 = ([System.Text.Encoding]::Default.CodePage -eq 936)

function Invoke-DecoderSequence {
    <# Feeds chunks into a real AgentElevation.LineDecoder; -IdleAfterEach simulates a 250 ms gap (200 ms threshold). #>
    param(
        [string]$Mode = 'auto',
        [array]$Chunks,
        [switch]$IdleAfterEach,
        [switch]$ByteAtATime,
        [int]$OemCodePage = 0
    )
    $emits = New-Object 'System.Collections.Generic.List[string]'
    $cb = [System.Action[string]]{ param($s) $emits.Add($s) }
    $dec = if ($OemCodePage -gt 0) {
        New-Object AgentElevation.LineDecoder($Mode, $cb, $OemCodePage)
    }
    else {
        New-Object AgentElevation.LineDecoder($Mode, $cb)
    }
    [long]$now = 0
    foreach ($c in $Chunks) {
        [byte[]]$b = $c
        if ($ByteAtATime) {
            for ($i = 0; $i -lt $b.Length; $i++) {
                $now += 10
                $dec.Feed([byte[]]@($b[$i]), 0, 1, $now)
            }
        }
        else {
            $now += 10
            $dec.Feed($b, 0, $b.Length, $now)
        }
        if ($IdleAfterEach) {
            $now += 250
            $dec.FlushIfIdle($now, 200)
        }
    }
    $dec.FlushEof()
    return , $emits.ToArray()
}

function Assert-Emits {
    param([string[]]$Actual, [string[]]$Expected, [string]$Label)
    $ok = ($Actual.Count -eq $Expected.Count)
    for ($i = 0; $ok -and $i -lt $Expected.Count; $i++) { $ok = ($Actual[$i] -ceq $Expected[$i]) }
    if (-not $ok) { throw "${Label}: expected $(ConvertTo-Json @($Expected) -Compress) got $(ConvertTo-Json @($Actual) -Compress)" }
}

try {
# --- TIER 1 ---
Invoke-TestCase -Id 'A4-T1-01' -Name 'ASCII \r\n and bare \n line splitting preserves exact line endings' -Body {
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, $utf8.GetBytes("line1`r`nline2`nline3"))) @("line1`r`n", "line2`n", 'line3') 'ASCII'
    'Preserved CRLF, bare LF, and EOF tail'
}

Invoke-TestCase -Id 'A4-T1-02' -Name 'icacls-style CP936 summary line decodes cleanly in auto and oem' -Body {
    $txt = "已成功处理 1 个文件; 处理 0 个文件时失败`r`n"
    $bytes = $cp936.GetBytes($txt)
    Assert-Emits (Invoke-DecoderSequence -Mode 'auto' -OemCodePage 936 -Chunks @(, $bytes)) @($txt) 'auto'
    Assert-Emits (Invoke-DecoderSequence -Mode 'oem' -OemCodePage 936 -Chunks @(, $bytes)) @($txt) 'oem'
    'Decoded icacls-style CP936 in both auto and oem'
}

Invoke-TestCase -Id 'A4-T1-03' -Name 'netsh-style UTF-8 lines decode cleanly in auto and utf8' -Body {
    $l1 = "域配置文件 设置: `r`n"; $l2 = "确定。`r`n"
    $bytes = $utf8.GetBytes($l1 + $l2)
    Assert-Emits (Invoke-DecoderSequence -Mode 'auto' -Chunks @(, $bytes)) @($l1, $l2) 'auto'
    Assert-Emits (Invoke-DecoderSequence -Mode 'utf8' -Chunks @(, $bytes)) @($l1, $l2) 'utf8'
    'Decoded netsh-style UTF-8 in both auto and utf8'
}

Invoke-TestCase -Id 'A4-T1-04' -Name 'UTF-16LE with FF FE BOM (incl. U+4E0A and multi-line CJK) does not split on 0x0A byte' -Body {
    # FF FE + U+4E0A (0A 4E) + LF (0A 00) + 'ok' + LF
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, [byte[]](0xFF, 0xFE, 0x0A, 0x4E, 0x0A, 0x00, 0x6F, 0x00, 0x6B, 0x00, 0x0A, 0x00))) @(([char]0x4E0A + "`n"), "ok`n") 'U+4E0A'
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, [byte[]](0xFF, 0xFE, 0x0A, 0x4E, 0x0A, 0x00, 0x0B, 0x4E, 0x0A, 0x00))) @(([char]0x4E0A + "`n"), ([char]0x4E0B + "`n")) 'multi-line CJK'
    'U+4E0A (0A 4E) and multi-line CJK framed at 2-byte 0A 00 boundaries'
}

Invoke-TestCase -Id 'A4-T1-05' -Name 'BOM-less UTF-16LE (cmd /u & bare-LF multi-line) detected and decoded' -Body {
    $txt = "Hello 状态`r`n"
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, $utf16le.GetBytes($txt))) @($txt) 'CRLF'
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, $utf16le.GetBytes("A`nB`n"))) @("A`n", "B`n") 'bare LF'
    'BOM-less UTF-16LE (CRLF and multi-line bare LF) decoded cleanly'
}

Invoke-TestCase -Id 'A4-T1-06' -Name 'Explicit -Encoding utf8/oem/utf16 overrides behave deterministically' -Body {
    # CP936 "状态" bytes (D7 B4 CC AC) forced as utf8 yield U+05F4 U+032C instead of the auto fallback
    $cpBytes = $cp936.GetBytes("状态`n")
    Assert-Emits (Invoke-DecoderSequence -Mode 'utf8' -Chunks @(, $cpBytes)) @(([char]0x05F4) + ([char]0x032C) + "`n") 'utf8'
    Assert-Emits (Invoke-DecoderSequence -Mode 'oem' -OemCodePage 936 -Chunks @(, $cpBytes)) @("状态`n") 'oem'
    Assert-Emits (Invoke-DecoderSequence -Mode 'utf16' -Chunks @(, $utf16le.GetBytes("状态`n"))) @("状态`n") 'utf16'
    'Verified explicit utf8, oem, and utf16 overrides'
}

# --- TIER 2 ---
Invoke-TestCase -Id 'A4-T2-01' -Name '2-byte UTF-8 false-positive "状态/系统/目录/未知/小" in CP936 falls back to Chinese' -Body {
    $target = "状态/系统/目录/未知/小`r`n"
    $cpBytes = $cp936.GetBytes($target)
    $null = $Utf8Strict.GetString($cpBytes) # the vector really is valid strict UTF-8
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, $cpBytes)) @($target) 'false positive'
    '100% 2-byte UTF-8 false positive decoded as CP936 Chinese'
}

Invoke-TestCase -Id 'A4-T2-02' -Name 'Mixed 3-byte CJK + 2-byte Latin ("状态 — é" and "状态 é") stays UTF-8' -Body {
    foreach ($v in @("状态 — é`n", "状态 é`n")) {
        Assert-Emits (Invoke-DecoderSequence -Chunks @(, $utf8.GetBytes($v))) @($v) 'mixed'
    }
    'Preserved UTF-8 é and — alongside 3-byte CJK'
}

Invoke-TestCase -Id 'A4-T2-03' -Name 'Per-line mixed encodings (CP936 -> UTF-8 -> CP936 false-pos) in one stream' -Body {
    $chunks = @($cp936.GetBytes("已成功`r`n"), $utf8.GetBytes("状态 关闭。`n"), $cp936.GetBytes("状态`n"))
    $all = [byte[]]($chunks | ForEach-Object { $_ })
    Assert-Emits (Invoke-DecoderSequence -OemCodePage 936 -Chunks @(, $all)) @("已成功`r`n", "状态 关闭。`n", "状态`n") 'mixed stream'
    'Decoded CP936/UTF-8/CP936 lines of one stream independently'
}

Invoke-TestCase -Id 'A4-T2-04' -Name '64 KB (65536) cap BVA: 65535 buffered, 65536 splits mid-UTF-8 & mid-CP936 losslessly, 65537' -Body {
    $emits = New-Object 'System.Collections.Generic.List[string]'
    $dec = New-Object AgentElevation.LineDecoder('auto', [System.Action[string]]{ param($s) $emits.Add($s) })
    $b65535 = [byte[]](0x61) * 65535
    $dec.Feed($b65535, 0, $b65535.Length, 1)
    if ($emits.Count -ne 0) { throw "65535 bytes should remain buffered, got $($emits.Count) emits" }
    $dec.Feed([byte[]](0x61, 0x62), 0, 2, 2)
    $dec.FlushEof()
    if ($emits.Count -ne 2 -or $emits[0].Length -ne 65536 -or $emits[1] -cne 'b') { throw "65537 ASCII split mismatch: count=$($emits.Count)" }

    # 65534 'a' + E7 8A (3-byte UTF-8 '状' split at 65536) + B6
    $part1 = [byte[]](0x61) * 65536; $part1[65534] = 0xE7; $part1[65535] = 0x8A
    $eU8 = Invoke-DecoderSequence -Chunks @($part1, [byte[]](0xB6))
    if ($eU8.Count -ne 2 -or $eU8[0].Length -ne 65534 -or $eU8[1] -cne '状') { throw "64KB mid-UTF-8 split failed: count=$($eU8.Count)" }

    # 65535 'a' + D7 (2-byte CP936 '状' split at 65536) + B4
    $part2 = [byte[]](0x61) * 65536; $part2[65535] = 0xD7
    $eCp = Invoke-DecoderSequence -OemCodePage 936 -Chunks @($part2, [byte[]](0xB4))
    if ($eCp.Count -ne 2 -or $eCp[0].Length -ne 65535 -or $eCp[1] -cne '状') { throw "64KB mid-CP936 split failed: count=$($eCp.Count)" }
    '65535/65536/65537 and 64KB mid-UTF8/mid-CP936 splits passed losslessly'
}

Invoke-TestCase -Id 'A4-T2-05' -Name 'Idle holdback (1+2/2+1/3+1 UTF-8, CP936 lead, double idle no-op)' -Body {
    Assert-Emits (Invoke-DecoderSequence -IdleAfterEach -Chunks @([byte[]](0x48, 0x69, 0x20, 0xE7), [byte[]](0x8A, 0xB6))) @('Hi ', '状') '1+2'
    Assert-Emits (Invoke-DecoderSequence -IdleAfterEach -Chunks @([byte[]](0x48, 0x69, 0x20, 0xE7, 0x8A), [byte[]](0xB6))) @('Hi ', '状') '2+1'
    Assert-Emits (Invoke-DecoderSequence -IdleAfterEach -Chunks @([byte[]](0x48, 0x69, 0x20, 0xF0, 0x9F, 0x98), [byte[]](0x80))) @('Hi ', [System.Char]::ConvertFromUtf32(0x1F600)) '3+1'
    Assert-Emits (Invoke-DecoderSequence -IdleAfterEach -OemCodePage 936 -Chunks @([byte[]](0xD6, 0xD0, 0xB9), [byte[]](0xFA))) @('中', '国') 'CP936 lead'

    $emits = New-Object 'System.Collections.Generic.List[string]'
    $dec = New-Object AgentElevation.LineDecoder('auto', [System.Action[string]]{ param($s) $emits.Add($s) })
    $dec.Feed([byte[]](0xE7), 0, 1, 0)
    $dec.FlushIfIdle(300, 200)
    $dec.FlushIfIdle(600, 200)
    if ($emits.Count -ne 0) { throw "Double idle flush on a lone lead byte emitted $($emits.Count) times" }
    $dec.Feed([byte[]](0x8A, 0xB6), 0, 2, 700)
    $dec.FlushIfIdle(650, 200)
    if ($emits.Count -ne 0) { throw 'Idle flush fired before the idle threshold elapsed' }
    $dec.FlushIfIdle(1000, 200)
    Assert-Emits $emits.ToArray() @('状') 'held-back completion'
    'Split UTF-8/CP936 holdback, idle threshold, and double-idle invariants passed'
}

Invoke-TestCase -Id 'A4-T2-06' -Name 'FlushEof emits dangling byte without hanging and strips UTF-8 EF BB BF BOM' -Body {
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, [byte[]](0xEF, 0xBB, 0xBF, 0xE7, 0x8A, 0xB6, 0x0A))) @("状`n") 'UTF-8 BOM'
    $eEof = Invoke-DecoderSequence -Chunks @(, [byte[]](0x41, 0xE7))
    if ($eEof.Count -ne 1 -or $eEof[0].Length -lt 2) { throw 'FlushEof dropped dangling byte' }
    'UTF-8 BOM stripped and FlushEof drained dangling byte'
}

Invoke-TestCase -Id 'A4-T2-08' -Name 'Blank lines in BOM-less UTF-16LE (leading, consecutive) stay aligned, bulk and byte-at-a-time' -Body {
    $vectors = @(
        @{ Text = "`nA`n"; Expect = @("`n", "A`n") },
        @{ Text = "A`n`nB`n"; Expect = @("A`n", "`n", "B`n") },
        @{ Text = "`n`n状态`r`n`nZ"; Expect = @("`n", "`n", "状态`r`n", "`n", 'Z') }
    )
    foreach ($v in $vectors) {
        $raw = $utf16le.GetBytes($v.Text)
        Assert-Emits (Invoke-DecoderSequence -Chunks @(, $raw)) $v.Expect "bulk [$($v.Text)]"
        Assert-Emits (Invoke-DecoderSequence -Chunks @(, $raw) -ByteAtATime) $v.Expect "byte-at-a-time [$($v.Text)]"
    }
    # A lone LF in a byte-mode stream must still be a plain blank line (no UTF-16 misdetection).
    Assert-Emits (Invoke-DecoderSequence -Chunks @(, $utf8.GetBytes("`nx`n`n")) -ByteAtATime) @("`n", "x`n", "`n") 'byte-mode blank lines'
    "All $($vectors.Count) UTF-16LE blank-line vectors aligned (bulk + byte-at-a-time); byte-mode blank lines intact"
}

Invoke-TestCase -Id 'A4-T2-09' -Name 'Decoder throughput sanity: 50 MB of CRLF lines (auto + utf8) and 16 MB single-line (64 KB cap path) stay lossless within a bounded time' -Body {
    $lineBytes = [System.Text.Encoding]::ASCII.GetBytes("The quick brown fox jumps over the lazy dog 0123456789 abcdefghijklmnop`r`n")
    $chunk = New-Object byte[] 4096
    for ($i = 0; $i -lt $chunk.Length; $i++) { $chunk[$i] = $lineBytes[$i % $lineBytes.Length] }
    $noLf = New-Object byte[] 4096
    for ($i = 0; $i -lt $noLf.Length; $i++) { $noLf[$i] = [byte][char]'x' }

    $summary = @()
    foreach ($case in @(
        @{ Label = 'auto CRLF 50MB'; Mode = 'auto'; Data = $chunk; Times = 12800; MaxMs = 30000 },
        @{ Label = 'utf8 CRLF 50MB'; Mode = 'utf8'; Data = $chunk; Times = 12800; MaxMs = 30000 },
        @{ Label = 'auto single-line 16MB'; Mode = 'auto'; Data = $noLf; Times = 4096; MaxMs = 30000 }
    )) {
        $counter = New-Object AeDecoderTest.Counter
        $dec = New-Object AgentElevation.LineDecoder($case.Mode, [System.Delegate]::CreateDelegate([System.Action[string]], $counter, 'On'))
        $feedType = [System.Action``4].MakeGenericType([type[]]@([byte[]], [int], [int], [long]))
        $feed = [System.Delegate]::CreateDelegate($feedType, $dec, 'Feed')
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        [AeDecoderTest.Counter]::Pump($feed, $case.Data, $case.Times)
        $dec.FlushEof()
        $sw.Stop()
        $expectedChars = [long]$case.Data.Length * $case.Times
        if ($counter.Chars -ne $expectedChars) { throw "$($case.Label): lossy decode, $($counter.Chars) chars vs $expectedChars bytes" }
        if ($sw.ElapsedMilliseconds -gt $case.MaxMs) { throw "$($case.Label): too slow ($($sw.ElapsedMilliseconds) ms > $($case.MaxMs) ms)" }
        $summary += "$($case.Label)=$($sw.ElapsedMilliseconds) ms"
    }
    "Lossless and bounded: $($summary -join ', ')"
}

Invoke-TestCase -Id 'A4-T2-10' -Name 'Generic OEM holdback: CP437/CP850 single-byte 0x81..0xFE emits on FlushIfIdle; CP932 0x82 0xA0 holds back lead byte' -Body {
    foreach ($cp in @(437, 850)) {
        $enc = [System.Text.Encoding]::GetEncoding($cp)
        $allBytes = [byte[]](0x81..0xFE)
        $emits = New-Object 'System.Collections.Generic.List[string]'
        $dec = New-Object AgentElevation.LineDecoder('oem', [System.Action[string]]{ param($s) $emits.Add($s) }, $cp)
        $dec.Feed($allBytes, 0, $allBytes.Length, 0)
        $dec.FlushIfIdle(300, 200)
        if ($emits.Count -ne 1 -or $emits[0] -cne $enc.GetString($allBytes)) {
            throw "CP$cp single-byte OEM did not emit 0x81..0xFE immediately on FlushIfIdle (count=$($emits.Count))"
        }
        $dec.FlushEof()
        if ($emits.Count -ne 1) { throw "CP$cp FlushEof emitted extra trailing chunk" }

        # Single byte 0x82 (a DBCS lead in CP932/CP936) must also emit immediately (holdback = 0) on single-byte OEM.
        $emits2 = New-Object 'System.Collections.Generic.List[string]'
        $dec2 = New-Object AgentElevation.LineDecoder('oem', [System.Action[string]]{ param($s) $emits2.Add($s) }, $cp)
        $dec2.Feed([byte[]](0x82), 0, 1, 0)
        $dec2.FlushIfIdle(300, 200)
        if ($emits2.Count -ne 1 -or $emits2[0] -cne $enc.GetString([byte[]](0x82))) {
            throw "CP$cp single-byte 0x82 was held back on FlushIfIdle (count=$($emits2.Count))"
        }
    }

    # CP932 (Shift-JIS): 0x82 0xA0 = 'あ' (U+3042); lone 0x82 must hold back on FlushIfIdle, then decode cleanly on 0xA0.
    $expectedChar = [string][char]0x3042
    $sjisEmits = New-Object 'System.Collections.Generic.List[string]'
    $sjisDec = New-Object AgentElevation.LineDecoder('oem', [System.Action[string]]{ param($s) $sjisEmits.Add($s) }, 932)
    $sjisDec.Feed([byte[]](0x82), 0, 1, 0)
    $sjisDec.FlushIfIdle(300, 200)
    if ($sjisEmits.Count -ne 0) {
        throw "CP932 lone lead 0x82 was not held back on FlushIfIdle (count=$($sjisEmits.Count))"
    }
    $sjisDec.Feed([byte[]](0xA0), 0, 1, 400)
    $sjisDec.FlushIfIdle(700, 200)
    $sjisDec.FlushEof()
    Assert-Emits $sjisEmits.ToArray() @($expectedChar) 'CP932 split 0x82 0xA0'
    Assert-Emits (Invoke-DecoderSequence -Mode 'oem' -IdleAfterEach -OemCodePage 932 -Chunks @([byte[]](0x48, 0x69, 0x20, 0x82), [byte[]](0xA0))) @('Hi ', $expectedChar) 'CP932 prefix+split'

    'Verified CP437/CP850 immediate 0x81..0xFE emit (holdback=0) and CP932 0x82 0xA0 split DBCS holdback'
}

Invoke-TestCase -Id 'A4-T2-07' -Name 'Real JobProcessRunner pump (200 ms idle flush) on icacls.exe, netsh.exe, cmd /u, and delayed-stdin choice.exe' -Body {
    function Invoke-RealPump([string]$Exe, [string]$ArgLine, [int]$StdinDelayMs = -1) {
        $rec = New-Object AeDecoderTest.FrameRecorder
        $run = [System.Action]{ $script:pumpExit = [AgentElevation.JobProcessRunner]::Run($rec, $Exe, $ArgLine, $env:TEMP, 'auto', 500, 200, 1000, $false) }
        if ($StdinDelayMs -ge 0) { [AeDecoderTest.StdinScope]::Run($run, $rec, $StdinDelayMs, "Y`r`n") }
        else { [AeDecoderTest.StdinScope]::Run($run, $rec, -1, '') }
        return , @($rec.Frames)
    }
    $textOf = { param($frames) (@($frames | Where-Object { $_.Type -eq 1 } | ForEach-Object { $_.Text }) -join '') }
    $sys32 = [Environment]::SystemDirectory
    $isZhUi = ([System.Globalization.CultureInfo]::CurrentUICulture.Name -like 'zh*')

    $zhDir = Join-Path $env:TEMP ('ae-dec-状态-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $zhDir -Force | Out-Null
    try {
        $icacls = Invoke-RealPump (Join-Path $sys32 'icacls.exe') "`"$zhDir`""
        $netsh = Invoke-RealPump (Join-Path $sys32 'netsh.exe') 'advfirewall show allprofiles state'
        $cmdU = Invoke-RealPump (Join-Path $sys32 'cmd.exe') '/u /c echo Hello 状态'
        $cmdOem = if ($isCp936) { Invoke-RealPump (Join-Path $sys32 'cmd.exe') '/c echo 状态/系统/目录/未知/小' } else { @() }
        foreach ($f in @($icacls, $netsh, $cmdU)) {
            if (-not ($f | Where-Object { $_.Type -eq 3 })) { throw 'Missing exit-code frame' }
            if ((& $textOf $f) -match [char]0xFFFD) { throw "Replacement characters in pumped output: $(& $textOf $f)" }
        }
        if ((& $textOf $cmdU) -notmatch 'Hello 状态') { throw "cmd /u UTF-16LE failed: $(& $textOf $cmdU)" }
        if ($isCp936) {
            if ((& $textOf $icacls) -notmatch 'ae-dec-状态-') { throw "icacls CP936 path mojibake: $(& $textOf $icacls)" }
            if ((& $textOf $cmdOem) -notmatch '状态/系统/目录/未知/小') { throw "cmd /c CP936 false-pos mojibake: $(& $textOf $cmdOem)" }
        }
        if ($isZhUi) {
            if ((& $textOf $icacls) -notmatch '已成功处理') { throw "icacls zh-CN summary missing: $(& $textOf $icacls)" }
            if ((& $textOf $netsh) -notmatch '状态' -or (& $textOf $netsh) -notmatch '确定') { throw "netsh zh-CN UTF-8 mojibake: $(& $textOf $netsh)" }
        }
        else {
            if ((& $textOf $icacls) -notmatch 'Successfully processed') { throw "icacls en-US summary missing: $(& $textOf $icacls)" }
            if ((& $textOf $netsh) -notmatch 'State' -or (& $textOf $netsh) -notmatch 'Ok\.') { throw "netsh en-US output mismatch: $(& $textOf $netsh)" }
        }
    }
    finally {
        Remove-Item -LiteralPath $zhDir -Force -ErrorAction SilentlyContinue
    }

    # choice.exe prints its prompt without a newline and then blocks on stdin: the idle flush
    # must deliver the prompt BEFORE the delayed stdin answer arrives.
    $choice = Invoke-RealPump (Join-Path $sys32 'choice.exe') '/C YN /M "状态"' 750
    $promptRx = if ($isCp936) { '状态 \[Y,N\]\?' } else { '\[Y,N\]\?' }
    $prompt = $choice | Where-Object { $_.Type -eq 1 -and $_.Text -match $promptRx } | Select-Object -First 1
    $stdinMark = $choice | Where-Object { $_.Type -eq -1 } | Select-Object -First 1
    if (-not $prompt) { throw "choice.exe prompt missing: $(& $textOf $choice)" }
    if (-not $stdinMark -or $prompt.Ms -ge $stdinMark.Ms) { throw "choice.exe prompt was not idle-flushed before stdin (prompt=$($prompt.Ms) ms, stdin=$($stdinMark.Ms) ms)" }
    $exitFrame = $choice | Where-Object { $_.Type -eq 3 } | Select-Object -First 1
    if (-not $exitFrame -or $exitFrame.Text -ne '1') { throw "choice.exe should exit 1 after 'Y', got: $($exitFrame.Text)" }
    $note = if ($isCp936) { "ACP=936 UI=$([System.Globalization.CultureInfo]::CurrentUICulture.Name)" } else { 'CP936 checks skipped (ACP != 936)' }
    "icacls/netsh/cmd-u clean; choice prompt flushed at $($prompt.Ms) ms before stdin at $($stdinMark.Ms) ms; $note"
}

Invoke-TestCase -Id 'A4-REPO-01' -Name 'Runner never calls SetConsoleOutputCP (comment-stripped negative pin)' -Body {
    $srcPs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'runner\Invoke-ElevatedRunner.ps1') -StripCComments
    $srcCs = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'runner\RunnerNative.cs') -StripCComments
    if ($srcPs -match 'SetConsoleOutputCP' -or $srcCs -match 'SetConsoleOutputCP') { throw 'Runner must NOT call SetConsoleOutputCP' }
    'No SetConsoleOutputCP in runner PS/CS code'
}

Invoke-TestCase -Id 'A4-T2-11' -Name 'JobProcessRunner closes hJob cleanly and emits zero frame 1/2 output after frame 3 when grandchild holds stdout' -Body {
    $runnerCsText = Get-CommentStrippedText -Path (Join-Path $RepoRoot 'runner\RunnerNative.cs') -StripCComments
    if ($runnerCsText -notmatch 'JobTerminated' -or $runnerCsText -notmatch 'PipeBroken\s*=\s*true') {
        throw 'RunnerNative.cs must synchronize PipeBroken and JobTerminated when closing hJob'
    }

    $rec = New-Object AeDecoderTest.FrameRecorder
    $cmdExe = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $childCmd = Join-Path $env:TEMP ('ae-grandchild-' + [Guid]::NewGuid().ToString('N') + '.cmd')
    $parentCmd = Join-Path $env:TEMP ('ae-parent-' + [Guid]::NewGuid().ToString('N') + '.cmd')
    try {
        [System.IO.File]::WriteAllText($childCmd, "@echo off`r`nping -n 2 127.0.0.1 >nul`r`necho POST_EXIT_LINE`r`nexit /b 0`r`n", [System.Text.Encoding]::ASCII)
        [System.IO.File]::WriteAllText($parentCmd, "@echo off`r`nstart /b `"`" `"$cmdExe`" /c `"$childCmd`"`r`necho PARENT_LINE`r`nexit /b 7`r`n", [System.Text.Encoding]::ASCII)
        $exit = [AgentElevation.JobProcessRunner]::Run($rec, $cmdExe, "/c `"$parentCmd`"", $env:TEMP, 'utf8', 500, 50, 150, $false)
        if ($exit -ne 7) {
            throw "Expected parent exit code 7, got $exit"
        }
        Start-Sleep -Milliseconds 1300
        $frames = @($rec.Frames)
        $exitIdx = -1
        for ($i = 0; $i -lt $frames.Count; $i++) {
            if ($frames[$i].Type -eq 3) {
                $exitIdx = $i
                break
            }
        }
        if ($exitIdx -lt 0 -or $frames[$exitIdx].Text -ne '7') {
            throw "Missing exit frame 3 (7) in recorded frames: $($frames | ConvertTo-Json -Compress)"
        }
        $afterExit = @()
        for ($i = $exitIdx + 1; $i -lt $frames.Count; $i++) {
            if ($frames[$i].Type -in @(1, 2, 3)) {
                $afterExit += $frames[$i]
            }
        }
        if ($afterExit.Count -gt 0) {
            throw "Detected $($afterExit.Count) frame(s) emitted after frame 3: $($afterExit | ConvertTo-Json -Compress)"
        }
        "Verified exit=7 with zero post-frame-3 frames ($($frames.Count) total frames)"
    }
    finally {
        foreach ($f in @($childCmd, $parentCmd)) {
            if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        }
    }
}

Invoke-RegisteredTestCases -Salt 'Test-Decoder'
}
finally {
}

exit (Complete-TestModule -Module 'Test-Decoder.ps1' -JsonReport $JsonReport)
