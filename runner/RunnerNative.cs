using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace AgentElevation
{
    public static class RunnerNative
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle Pipe, out uint ServerProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(
            IntPtr hProcess,
            out long lpCreationTime,
            out long lpExitTime,
            out long lpKernelTime,
            out long lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static void VerifyPipeServerIdentity(SafePipeHandle pipeHandle, int expectedPid, long expectedCreationFileTime)
        {
            if (pipeHandle == null || pipeHandle.IsInvalid)
            {
                throw new InvalidOperationException("RUNNER_ERROR:Pipe handle is invalid.");
            }

            uint serverPid;
            if (!GetNamedPipeServerProcessId(pipeHandle, out serverPid))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetNamedPipeServerProcessId failed.");
            }

            if (unchecked((int)serverPid) != expectedPid)
            {
                throw new UnauthorizedAccessException(
                    string.Format("Pipe server PID mismatch: expected {0}, actual {1}.", expectedPid, serverPid));
            }

            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, serverPid);
            if (hProc == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess on pipe server PID failed.");
            }

            try
            {
                long creationTime;
                long exitTime;
                long kernelTime;
                long userTime;
                if (!GetProcessTimes(hProc, out creationTime, out exitTime, out kernelTime, out userTime))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcessTimes on pipe server PID failed.");
                }

                if (creationTime != expectedCreationFileTime)
                {
                    throw new UnauthorizedAccessException(
                        string.Format("Pipe server StartTime mismatch: expected {0}, actual {1}.", expectedCreationFileTime, creationTime));
                }
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        // SYNC-INVARIANT [SYNC-EE-QUOTE-ARG]: Mirror of EE/sidecars/broker/helper/UacPipeSession.cs:BrokerEngine.QuoteArg. Keep both implementations in sync.
        public static string QuoteCommandLineArg(string arg)
        {
            if (string.IsNullOrEmpty(arg))
            {
                return "\"\"";
            }

            bool needsQuotes = false;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '"')
                {
                    needsQuotes = true;
                    break;
                }
            }

            if (!needsQuotes)
            {
                return arg;
            }

            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }

            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }
        // END SYNC-INVARIANT [SYNC-EE-QUOTE-ARG]

        public static string BuildCommandLineArgs(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                return string.Empty;
            }

            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(QuoteCommandLineArg(args[i]));
            }
            return sb.ToString();
        }

        public static void WriteFrame(Stream pipe, byte frameType, byte[] payload)
        {
            int payloadLen = (payload == null) ? 0 : payload.Length;
            byte[] frame = new byte[5 + payloadLen];
            frame[0] = frameType;
            uint ulen = unchecked((uint)payloadLen);
            frame[1] = (byte)(ulen & 0xFF);
            frame[2] = (byte)((ulen >> 8) & 0xFF);
            frame[3] = (byte)((ulen >> 16) & 0xFF);
            frame[4] = (byte)((ulen >> 24) & 0xFF);
            if (payloadLen > 0)
            {
                Buffer.BlockCopy(payload, 0, frame, 5, payloadLen);
            }
            pipe.Write(frame, 0, frame.Length);
            pipe.Flush();
        }

        public static void WriteErrorFrame(Stream pipe, string message)
        {
            if (pipe == null) return;
            byte[] payload = Encoding.UTF8.GetBytes(message ?? string.Empty);
            WriteFrame(pipe, 4, payload);
        }

        public static void WriteExitCodeFrame(Stream pipe, int exitCode)
        {
            if (pipe == null) return;
            WriteFrame(pipe, 3, BitConverter.GetBytes(exitCode));
        }
    }

    public sealed class LineDecoder
    {
        public const int MaxLineBytes = 65536;

        private enum Mode { Auto, Utf8, Oem, Utf16 }

        public readonly object SyncRoot = new object();

        // Invoked (outside the lock) when buffered bytes appear that now need an idle-flush deadline.
        public Action IdleArmed { get; set; }

        private readonly Mode _mode;
        private readonly Action<string> _onText;
        private byte[] _buf = new byte[4096];
        private int _len;

        private readonly UTF8Encoding _utf8Strict = new UTF8Encoding(false, true);
        private readonly Encoding _cp936Strict;
        private readonly int _oemCodePage;
        private readonly Encoding _oemReplace;
        private readonly Encoding _utf16Le;

        private long _lastByteMs;
        private bool _idleChecked;
        private bool _utf16BomStream;
        private bool _streamStarted;
        private bool _lineSawMultiByteUtf8;
        private bool _pendingLoneLf;

        [DllImport("kernel32.dll")]
        private static extern uint GetOEMCP();

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsDBCSLeadByteEx(uint CodePage, byte TestChar);

        private static int ResolveActiveOemCodePage()
        {
            try
            {
                uint cp = GetOEMCP();
                if (cp > 0 && cp <= int.MaxValue)
                {
                    Encoding.GetEncoding((int)cp);
                    return (int)cp;
                }
            }
            catch { }

            try
            {
                int fallback = CultureInfo.CurrentCulture.TextInfo.OEMCodePage;
                if (fallback > 0)
                {
                    Encoding.GetEncoding(fallback);
                    return fallback;
                }
            }
            catch { }

            return 936;
        }

        public LineDecoder(string encodingMode, Action<string> onText)
            : this(encodingMode, onText, ResolveActiveOemCodePage())
        {
        }

        public LineDecoder(string encodingMode, Action<string> onText, int oemCodePage)
        {
            string m = string.IsNullOrEmpty(encodingMode) ? "auto" : encodingMode.ToLowerInvariant();
            _mode = m == "utf8" ? Mode.Utf8 : m == "oem" ? Mode.Oem : m == "utf16" ? Mode.Utf16 : Mode.Auto;
            _onText = onText;
            _oemCodePage = oemCodePage > 0 ? oemCodePage : ResolveActiveOemCodePage();
            _cp936Strict = Encoding.GetEncoding(936, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
            _oemReplace = Encoding.GetEncoding(_oemCodePage);
            _utf16Le = new UnicodeEncoding(false, false, false);
        }

        // Absolute stopwatch time at which buffered bytes become idle-flushable; Int64.MaxValue when none.
        public long IdleDeadlineMs(int idleThresholdMs)
        {
            lock (SyncRoot)
            {
                return (_len == 0 || _idleChecked) ? long.MaxValue : _lastByteMs + idleThresholdMs;
            }
        }

        public void Feed(byte[] data, int offset, int count, long nowMs)
        {
            if (data == null || count <= 0) return;

            List<string> emitted = null;
            bool arm = false;
            lock (SyncRoot)
            {
                bool hadDeadline = _len > 0 && !_idleChecked;
                _lastByteMs = nowMs;
                _idleChecked = false;

                int i = offset;
                int end = offset + count;
                while (i < end)
                {
                    // Byte modes (and auto mode once the first two bytes ruled out UTF-16LE): scan for LF
                    // and append whole segments instead of looping per byte.
                    if (_mode != Mode.Utf16 &&
                        (_mode != Mode.Auto || (!_pendingLoneLf && _len >= 2 && !IsUtf16BufferActive())))
                    {
                        int lf = Array.IndexOf(data, (byte)0x0A, i, end - i);
                        int segEnd = lf < 0 ? end : lf + 1;
                        int take = segEnd - i;
                        int room = MaxLineBytes - _len;
                        if (take < room || (take == room && lf >= 0))
                        {
                            Append(data, i, take);
                            i = segEnd;
                            if (lf >= 0) EmitLine(ref emitted, _len, false);
                        }
                        else
                        {
                            Append(data, i, room);
                            i += room;
                            EmitWithHoldback(ref emitted, true);
                        }
                        continue;
                    }

                    byte b = data[i++];

                    // Auto mode: a line consisting of a lone 0x0A is ambiguous until the next
                    // byte arrives. "0A 00" is a blank BOM-less UTF-16LE line; emitting it early
                    // as a byte-mode line would misalign every following UTF-16 code unit.
                    if (_pendingLoneLf)
                    {
                        _pendingLoneLf = false;
                        if (b == 0x00)
                        {
                            _utf16BomStream = true;
                            _len = 0;
                            _lineSawMultiByteUtf8 = false;
                            AddEmitted(ref emitted, "\n");
                            continue;
                        }
                        EmitLine(ref emitted, _len, false);
                    }

                    Append(data, i - 1, 1);

                    if (IsUtf16BufferActive())
                    {
                        if (_len >= 2 && (_len % 2) == 0 && _buf[_len - 2] == 0x0A && _buf[_len - 1] == 0x00)
                        {
                            EmitLine(ref emitted, _len, true);
                            continue;
                        }
                    }
                    else if (b == 0x0A)
                    {
                        if (_mode == Mode.Auto && _len == 1)
                        {
                            _pendingLoneLf = true;
                            continue;
                        }
                        EmitLine(ref emitted, _len, false);
                        continue;
                    }

                    if (_len >= MaxLineBytes)
                    {
                        EmitWithHoldback(ref emitted, true);
                    }
                }

                arm = !hadDeadline && _len > 0;
            }

            if (_onText != null && emitted != null)
            {
                for (int i = 0; i < emitted.Count; i++)
                {
                    _onText(emitted[i]);
                }
            }
            if (arm && IdleArmed != null) IdleArmed();
        }

        public void FlushIfIdle(long nowMs, int idleThresholdMs)
        {
            List<string> emitted = null;
            lock (SyncRoot)
            {
                if (_len == 0) return;
                if ((nowMs - _lastByteMs) < idleThresholdMs) return;

                _idleChecked = true;
                EmitWithHoldback(ref emitted, false);
            }

            if (_onText != null && emitted != null)
            {
                _onText(emitted[0]);
            }
        }

        public void FlushEof()
        {
            string emitted = null;
            lock (SyncRoot)
            {
                if (_len == 0) return;
                emitted = DecodeBuffer(_len, IsUtf16BufferActive());
                _len = 0;
                _lineSawMultiByteUtf8 = false;
                _pendingLoneLf = false;
            }

            if (_onText != null && !string.IsNullOrEmpty(emitted))
            {
                _onText(emitted);
            }
        }

        private void Append(byte[] src, int offset, int n)
        {
            if (_len + n > _buf.Length)
            {
                Array.Resize(ref _buf, Math.Max(_buf.Length * 2, _len + n));
            }
            Buffer.BlockCopy(src, offset, _buf, _len, n);
            _len += n;
        }

        private void Consume(int n)
        {
            if (n >= _len)
            {
                _len = 0;
                return;
            }
            Buffer.BlockCopy(_buf, n, _buf, 0, _len - n);
            _len -= n;
        }

        private static void AddEmitted(ref List<string> emitted, string s)
        {
            if (string.IsNullOrEmpty(s)) return;
            if (emitted == null) emitted = new List<string>();
            emitted.Add(s);
        }

        // Decode and drop the first len buffered bytes as one complete line.
        private void EmitLine(ref List<string> emitted, int len, bool utf16)
        {
            string s = DecodeBuffer(len, utf16);
            Consume(len);
            _lineSawMultiByteUtf8 = false;
            AddEmitted(ref emitted, s);
        }

        // Decode and drop everything except an incomplete trailing character sequence.
        private void EmitWithHoldback(ref List<string> emitted, bool resetLineState)
        {
            bool utf16 = IsUtf16BufferActive();
            int emitLen = _len - ComputeHoldback();
            if (emitLen <= 0) return;

            string s = DecodeBuffer(emitLen, utf16);
            Consume(emitLen);
            _pendingLoneLf = false;
            if (resetLineState) _lineSawMultiByteUtf8 = false;
            AddEmitted(ref emitted, s);
        }

        private bool IsUtf16BufferActive()
        {
            if (_mode == Mode.Utf16) return true;
            if (_mode != Mode.Auto) return false;

            if (_len >= 2 && _buf[0] == 0xFF && _buf[1] == 0xFE)
            {
                _utf16BomStream = true;
                return true;
            }
            if (_utf16BomStream)
            {
                return true;
            }
            if (_len >= 2 && _buf[0] != 0x00 && _buf[1] == 0x00)
            {
                // BOM-less UTF-16LE detected: make it sticky for the rest of the stream so
                // short/blank lines cannot fall back to byte mode and misalign code units.
                _utf16BomStream = true;
                return true;
            }
            return false;
        }

        private string DecodeBuffer(int len, bool utf16)
        {
            if (len <= 0) return string.Empty;
            _streamStarted = true;

            if (utf16)
            {
                int start = (len >= 2 && _buf[0] == 0xFF && _buf[1] == 0xFE) ? 2 : 0;
                if (len - start <= 0) return string.Empty;
                return _utf16Le.GetString(_buf, start, len - start);
            }

            if (_mode == Mode.Utf8)
            {
                int start = StripUtf8BomOffset(_buf, len);
                return Encoding.UTF8.GetString(_buf, start, len - start);
            }

            if (_mode == Mode.Oem)
            {
                return _oemReplace.GetString(_buf, 0, len);
            }

            // auto mode (non-UTF-16LE): strict UTF-8 -> 2-byte CJK CP936 heuristic -> OEM fallback
            int utf8Start = StripUtf8BomOffset(_buf, len);
            try
            {
                string utf8Text = _utf8Strict.GetString(_buf, utf8Start, len - utf8Start);
                bool hasNonAscii = false;
                bool allTwoByte = true;
                for (int i = 0; i < utf8Text.Length; i++)
                {
                    char c = utf8Text[i];
                    if (c >= 0x80)
                    {
                        hasNonAscii = true;
                        if (c > '\u07FF' || char.IsSurrogate(c))
                        {
                            allTwoByte = false;
                            _lineSawMultiByteUtf8 = true;
                            break;
                        }
                    }
                }

                if (hasNonAscii && allTwoByte && !_lineSawMultiByteUtf8)
                {
                    try
                    {
                        string cpText = _cp936Strict.GetString(_buf, 0, len);
                        if (ContainsCleanCjkIdeographs(cpText))
                        {
                            return cpText;
                        }
                    }
                    catch (DecoderFallbackException)
                    {
                        // Keep UTF-8 result
                    }
                }

                return utf8Text;
            }
            catch (DecoderFallbackException)
            {
                return _oemReplace.GetString(_buf, 0, len);
            }
        }

        private static int StripUtf8BomOffset(byte[] buf, int len)
        {
            return (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) ? 3 : 0;
        }

        private static bool ContainsCleanCjkIdeographs(string s)
        {
            bool hasCjk = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\uFFFD') return false;
                if (char.IsControl(c) && c != '\r' && c != '\n' && c != '\t') return false;
                if ((c >= '\u4E00' && c <= '\u9FFF') ||
                    (c >= '\u3400' && c <= '\u4DBF') ||
                    (c >= '\uF900' && c <= '\uFAFF'))
                {
                    hasCjk = true;
                }
            }
            return hasCjk;
        }

        private int ComputeHoldback()
        {
            if (IsUtf16BufferActive())
            {
                int holdback = _len % 2;
                int evenLen = _len - holdback;
                if (evenLen >= 2)
                {
                    int lastUnit = _buf[evenLen - 2] | (_buf[evenLen - 1] << 8);
                    if (lastUnit >= 0xD800 && lastUnit <= 0xDBFF)
                    {
                        holdback += 2;
                    }
                }
                return holdback;
            }
            if (_mode == Mode.Utf8)
            {
                return ComputeUtf8TailHoldback(_buf, _len);
            }
            if (_mode == Mode.Oem)
            {
                return ComputeOemTailHoldback(_buf, _len);
            }

            // auto mode: hold leading 0xFF until potential UTF-16LE BOM second byte 0xFE arrives
            if (!_streamStarted && _len == 1 && _buf[0] == 0xFF)
            {
                return 1;
            }

            // auto mode: test UTF-8 incomplete tail against strict UTF-8 prefix first
            int uTail = ComputeUtf8TailHoldback(_buf, _len);
            if (uTail > 0)
            {
                int prefixLen = _len - uTail;
                int start = StripUtf8BomOffset(_buf, prefixLen);
                try
                {
                    string decodedPrefix = _utf8Strict.GetString(_buf, start, prefixLen - start);
                    bool prefixHasMultibyte3Plus = false;
                    for (int i = 0; i < decodedPrefix.Length; i++)
                    {
                        if (decodedPrefix[i] > '\u07FF' || char.IsSurrogate(decodedPrefix[i]))
                        {
                            prefixHasMultibyte3Plus = true;
                            break;
                        }
                    }

                    if (prefixHasMultibyte3Plus || _lineSawMultiByteUtf8 || uTail >= 2 || prefixLen == 0)
                    {
                        return uTail;
                    }
                    // For uTail == 1 with only ASCII/2-byte prefix, trailing byte is in 0xC2..0xF4,
                    // which is an incomplete lead byte in BOTH UTF-8 and CP936 (0x81..0xFE).
                    return 1;
                }
                catch (DecoderFallbackException)
                {
                    // Prefix is not valid UTF-8 -> fall through to OEM pairing scan
                }
            }

            // If entire buffer fails strict UTF-8, check OEM pairing tail holdback
            try
            {
                int allStart = StripUtf8BomOffset(_buf, _len);
                _utf8Strict.GetCharCount(_buf, allStart, _len - allStart);
                return 0;
            }
            catch (DecoderFallbackException)
            {
                return ComputeOemTailHoldback(_buf, _len);
            }
        }

        private static int ComputeUtf8TailHoldback(byte[] buf, int n)
        {
            if (n <= 0) return 0;

            byte b1 = buf[n - 1];
            if (b1 < 0x80) return 0;
            if (b1 >= 0xC2 && b1 <= 0xF4) return 1;

            if (b1 >= 0x80 && b1 <= 0xBF)
            {
                if (n >= 2)
                {
                    byte b2 = buf[n - 2];
                    if (b2 >= 0xE0 && b2 <= 0xEF)
                    {
                        if ((b2 == 0xE0 && b1 < 0xA0) || (b2 == 0xED && b1 > 0x9F)) return 0;
                        return 2;
                    }
                    if (b2 >= 0xF0 && b2 <= 0xF4)
                    {
                        if ((b2 == 0xF0 && b1 < 0x90) || (b2 == 0xF4 && b1 > 0x8F)) return 0;
                        return 2;
                    }
                    if (b2 >= 0x80 && b2 <= 0xBF && n >= 3)
                    {
                        byte b3 = buf[n - 3];
                        if (b3 >= 0xF0 && b3 <= 0xF4)
                        {
                            if ((b3 == 0xF0 && b2 < 0x90) || (b3 == 0xF4 && b2 > 0x8F)) return 0;
                            return 3;
                        }
                    }
                }
            }

            return 0;
        }

        private int ComputeOemTailHoldback(byte[] buf, int n)
        {
            if (_oemReplace.IsSingleByte)
            {
                return 0;
            }
            if (_oemCodePage == 936)
            {
                return ComputeCp936TailHoldback(buf, n);
            }
            for (int i = 0; i < n; )
            {
                if (IsDBCSLeadByteEx((uint)_oemCodePage, buf[i]))
                {
                    if (i + 1 < n)
                    {
                        i += 2;
                    }
                    else
                    {
                        return 1;
                    }
                }
                else
                {
                    i += 1;
                }
            }
            return 0;
        }

        private static int ComputeCp936TailHoldback(byte[] buf, int n)
        {
            int i = 0;
            while (i < n)
            {
                byte b = buf[i];
                if (b <= 0x7F)
                {
                    i += 1;
                }
                else if (b >= 0x81 && b <= 0xFE)
                {
                    if (i + 1 < n)
                    {
                        byte b2 = buf[i + 1];
                        i += (b2 >= 0x40 && b2 <= 0xFE && b2 != 0x7F) ? 2 : 1;
                    }
                    else
                    {
                        return 1;
                    }
                }
                else
                {
                    i += 1;
                }
            }
            return 0;
        }
    }

    public static class JobProcessRunner
    {
        private const int STD_INPUT_HANDLE = -10;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint STARTF_USESTDHANDLES = 0x00000100;
        private const uint DUPLICATE_SAME_ACCESS = 0x00000002;
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint STILL_ACTIVE = 259;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOW
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetHandleInformation(IntPtr hObject, out uint lpdwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            IntPtr hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            uint dwDesiredAccess,
            bool bInheritHandle,
            uint dwOptions);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private sealed class RunState
        {
            public volatile bool PipeBroken;
            public int JobTerminated;
        }

        // Non-owning WaitHandle over a process handle so WaitAny can wait on process exit and stopEvent together.
        private sealed class ProcessWaitHandle : WaitHandle
        {
            public ProcessWaitHandle(IntPtr hProcess)
            {
                SafeWaitHandle = new SafeWaitHandle(hProcess, false);
            }
        }

        private static Thread StartPump(Stream source, LineDecoder decoder, Stopwatch sw)
        {
            Thread t = new Thread(delegate()
            {
                byte[] buf = new byte[4096];
                try
                {
                    while (true)
                    {
                        int n = source.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        decoder.Feed(buf, 0, n, sw.ElapsedMilliseconds);
                    }
                }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
            return t;
        }

        public static int Run(
            Stream pipe,
            string exePath,
            string arguments,
            string workDir,
            string encodingMode,
            int heartbeatMs,
            int idleFlushMs,
            int eofDrainMs,
            bool teeToConsole)
        {
            if (pipe == null) throw new ArgumentNullException("pipe");
            if (string.IsNullOrEmpty(exePath)) throw new ArgumentNullException("exePath");

            IntPtr outR = IntPtr.Zero;
            IntPtr outW = IntPtr.Zero;
            IntPtr errR = IntPtr.Zero;
            IntPtr errW = IntPtr.Zero;
            IntPtr ownedStdIn = IntPtr.Zero;
            IntPtr hJob = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();

            try
            {
                SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
                sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                sa.lpSecurityDescriptor = IntPtr.Zero;
                sa.bInheritHandle = true;

                if (!CreatePipe(out outR, out outW, ref sa, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe(stdout) failed.");
                if (!SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "SetHandleInformation(outR) failed.");

                if (!CreatePipe(out errR, out errW, ref sa, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe(stderr) failed.");
                if (!SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "SetHandleInformation(errR) failed.");

                IntPtr effectiveStdIn = IntPtr.Zero;
                IntPtr curStdIn = GetStdHandle(STD_INPUT_HANDLE);
                IntPtr invalidHandle = new IntPtr(-1);
                if (curStdIn != IntPtr.Zero && curStdIn != invalidHandle)
                {
                    uint stdInFlags;
                    if (GetHandleInformation(curStdIn, out stdInFlags))
                    {
                        if ((stdInFlags & HANDLE_FLAG_INHERIT) != 0)
                        {
                            effectiveStdIn = curStdIn;
                        }
                        else
                        {
                            IntPtr dupIn;
                            if (DuplicateHandle(GetCurrentProcess(), curStdIn, GetCurrentProcess(), out dupIn, 0, true, DUPLICATE_SAME_ACCESS))
                            {
                                ownedStdIn = dupIn;
                                effectiveStdIn = dupIn;
                            }
                        }
                    }
                }

                if (effectiveStdIn == IntPtr.Zero)
                {
                    IntPtr nulHandle = CreateFileW("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
                    if (nulHandle != IntPtr.Zero && nulHandle != invalidHandle)
                    {
                        ownedStdIn = nulHandle;
                        effectiveStdIn = nulHandle;
                    }
                }

                // Create Job Object WITHOUT JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                hJob = CreateJobObjectW(IntPtr.Zero, null);
                if (hJob == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed.");

                STARTUPINFOW si = new STARTUPINFOW();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdInput = effectiveStdIn;
                si.hStdOutput = outW;
                si.hStdError = errW;

                string fullCmd = "\"" + exePath + "\"" + (string.IsNullOrEmpty(arguments) ? string.Empty : (" " + arguments));
                StringBuilder cmdBuf = new StringBuilder(fullCmd);

                if (!CreateProcessW(
                    exePath,
                    cmdBuf,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    CREATE_SUSPENDED,
                    IntPtr.Zero,
                    workDir,
                    ref si,
                    out pi))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW failed.");
                }

                // Parent must close child write ends and any duplicated stdin immediately
                CloseHandle(outW); outW = IntPtr.Zero;
                CloseHandle(errW); errW = IntPtr.Zero;
                if (ownedStdIn != IntPtr.Zero) { CloseHandle(ownedStdIn); ownedStdIn = IntPtr.Zero; }

                if (!AssignProcessToJobObject(hJob, pi.hProcess))
                {
                    int err = Marshal.GetLastWin32Error();
                    TerminateProcess(pi.hProcess, 1);
                    throw new Win32Exception(err, "AssignProcessToJobObject failed.");
                }

                if (ResumeThread(pi.hThread) == 0xFFFFFFFF)
                {
                    int err = Marshal.GetLastWin32Error();
                    TerminateJobObject(hJob, 1);
                    throw new Win32Exception(err, "ResumeThread failed.");
                }
                CloseHandle(pi.hThread);
                pi.hThread = IntPtr.Zero;

                object pipeLock = new object();
                object consoleLock = new object();
                RunState state = new RunState();
                ManualResetEvent stopEvent = new ManualResetEvent(false);

                Action onPipeBroken = delegate
                {
                    state.PipeBroken = true;
                    if (Interlocked.Exchange(ref state.JobTerminated, 1) == 0)
                    {
                        TerminateJobObject(hJob, 1);
                    }
                    try
                    {
                        stopEvent.Set();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                };

                Func<byte, byte[], bool> tryWrite = delegate(byte frameType, byte[] payload)
                {
                    lock (pipeLock)
                    {
                        if (state.PipeBroken) return false;
                        try
                        {
                            RunnerNative.WriteFrame(pipe, frameType, payload);
                            return true;
                        }
                        catch (IOException) { }
                        catch (ObjectDisposedException) { }
                        onPipeBroken();
                        return false;
                    }
                };

                Action<byte, string> emitText = delegate(byte frameType, string text)
                {
                    if (string.IsNullOrEmpty(text)) return;

                    if (teeToConsole)
                    {
                        lock (consoleLock)
                        {
                            try { Console.Write(text); } catch { }
                        }
                    }

                    tryWrite(frameType, Encoding.UTF8.GetBytes(text));
                };

                Stopwatch sw = Stopwatch.StartNew();
                LineDecoder outDec = new LineDecoder(encodingMode, delegate(string text) { emitText(1, text); });
                LineDecoder errDec = new LineDecoder(encodingMode, delegate(string text) { emitText(2, text); });

                // Wakes the timer thread when a decoder first holds bytes that need an idle-flush deadline.
                AutoResetEvent wakeTimer = new AutoResetEvent(false);
                Action armTimer = delegate { try { wakeTimer.Set(); } catch (ObjectDisposedException) { } };
                outDec.IdleArmed = armTimer;
                errDec.IdleArmed = armTimer;

                FileStream outStream = new FileStream(new SafeFileHandle(outR, true), FileAccess.Read, 4096, false);
                outR = IntPtr.Zero;
                FileStream errStream = new FileStream(new SafeFileHandle(errR, true), FileAccess.Read, 4096, false);
                errR = IntPtr.Zero;

                Thread stdoutThread = StartPump(outStream, outDec, sw);
                Thread stderrThread = StartPump(errStream, errDec, sw);

                // Sleeps until the next heartbeat or idle-flush deadline (or stop), instead of ticking every 50 ms.
                Thread timerThread = new Thread(delegate()
                {
                    long lastHbMs = 0;
                    WaitHandle[] timerWaits = new WaitHandle[] { stopEvent, wakeTimer };
                    try
                    {
                        while (true)
                        {
                            long now = sw.ElapsedMilliseconds;
                            outDec.FlushIfIdle(now, idleFlushMs);
                            errDec.FlushIfIdle(now, idleFlushMs);

                            if ((now - lastHbMs) >= heartbeatMs)
                            {
                                lastHbMs = now;
                                if (!tryWrite(0, null)) break;
                            }

                            long next = Math.Min(lastHbMs + heartbeatMs,
                                Math.Min(outDec.IdleDeadlineMs(idleFlushMs), errDec.IdleDeadlineMs(idleFlushMs)));
                            int waitMs = (int)Math.Max(1L, next - sw.ElapsedMilliseconds);
                            if (WaitHandle.WaitAny(timerWaits, waitMs) == 0) break;
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                });
                timerThread.IsBackground = true;
                timerThread.Start();

                using (ProcessWaitHandle procWait = new ProcessWaitHandle(pi.hProcess))
                {
                    bool exited = WaitHandle.WaitAny(new WaitHandle[] { procWait, stopEvent }) == 0;
                    if (!exited)
                    {
                        procWait.WaitOne(1000);
                    }
                }

                uint rawExit = 1;
                if (!GetExitCodeProcess(pi.hProcess, out rawExit) || rawExit == STILL_ACTIVE)
                {
                    // Child still alive after the pipe broke (or exit code unreadable): never
                    // report STILL_ACTIVE (259) as a real exit code.
                    rawExit = 1;
                }
                int exitCode = unchecked((int)rawExit);

                bool timerStopped;
                if (!state.PipeBroken)
                {
                    Stopwatch drainSw = Stopwatch.StartNew();
                    int rem1 = Math.Max(0, eofDrainMs - (int)drainSw.ElapsedMilliseconds);
                    bool outDone = stdoutThread.Join(rem1);
                    int rem2 = Math.Max(0, eofDrainMs - (int)drainSw.ElapsedMilliseconds);
                    bool errDone = stderrThread.Join(rem2);

                    try { stopEvent.Set(); } catch (ObjectDisposedException) { }
                    timerStopped = timerThread.Join(500);

                    outDec.FlushEof();
                    errDec.FlushEof();

                    if (outDone) { try { outStream.Dispose(); } catch { } }
                    if (errDone) { try { errStream.Dispose(); } catch { } }

                    lock (pipeLock)
                    {
                        if (!state.PipeBroken)
                        {
                            try
                            {
                                RunnerNative.WriteExitCodeFrame(pipe, exitCode);
                            }
                            catch (IOException) { }
                            catch (ObjectDisposedException) { }
                        }
                        state.PipeBroken = true;
                        Interlocked.Exchange(ref state.JobTerminated, 1);
                    }
                }
                else
                {
                    try { stopEvent.Set(); } catch (ObjectDisposedException) { }
                    timerStopped = timerThread.Join(500);
                    lock (pipeLock)
                    {
                        state.PipeBroken = true;
                        Interlocked.Exchange(ref state.JobTerminated, 1);
                    }
                }

                if (timerStopped)
                {
                    stopEvent.Close();
                    wakeTimer.Close();
                }
                return exitCode;
            }
            finally
            {
                if (outW != IntPtr.Zero) CloseHandle(outW);
                if (errW != IntPtr.Zero) CloseHandle(errW);
                if (outR != IntPtr.Zero) CloseHandle(outR);
                if (errR != IntPtr.Zero) CloseHandle(errR);
                if (ownedStdIn != IntPtr.Zero) CloseHandle(ownedStdIn);
                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (hJob != IntPtr.Zero) CloseHandle(hJob);
            }
        }
    }
}
