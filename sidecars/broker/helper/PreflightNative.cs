using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace AgentElevation
{
    public sealed class PreflightResult
    {
        public bool Ok { get; private set; }
        public string Code { get; private set; }
        public int ExitCode { get; private set; }
        public string Detail { get; private set; }

        private PreflightResult() { }

        public static PreflightResult Pass(string detail)
        {
            return new PreflightResult { Ok = true, Code = "OK", ExitCode = 0, Detail = detail ?? string.Empty };
        }

        public static PreflightResult Fail(string code, int exitCode, string detail)
        {
            return new PreflightResult { Ok = false, Code = code, ExitCode = exitCode, Detail = detail ?? string.Empty };
        }

        /// <summary>Runner invalid / unverifiable (E_RUNNER_INVALID, 1204).</summary>
        public static PreflightResult RunnerInvalid(string detail)
        {
            return Fail("E_RUNNER_INVALID", 1204, detail);
        }

        public static PreflightResult NotInteractive(string detail)
        {
            return Fail("E_SESSION_NOT_INTERACTIVE", 1202, detail);
        }

        public Dictionary<string, object> ToDictionary()
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["ok"] = Ok;
            d["code"] = Code;
            d["exitCode"] = ExitCode;
            d["detail"] = Detail;
            return d;
        }

        public string ToJson()
        {
            StringBuilder sb = new StringBuilder(160);
            sb.Append("{\"ok\":");
            sb.Append(Ok ? "true" : "false");
            sb.Append(",\"code\":");
            AppendJsonString(sb, Code ?? string.Empty);
            sb.Append(",\"exitCode\":");
            sb.Append(ExitCode.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"detail\":");
            AppendJsonString(sb, Detail ?? string.Empty);
            sb.Append('}');
            return sb.ToString();
        }

        private static void AppendJsonString(StringBuilder sb, string value)
        {
            sb.Append('"');
            if (value != null)
            {
                for (int i = 0; i < value.Length; i++)
                {
                    char c = value[i];
                    switch (c)
                    {
                        case '\\': sb.Append("\\\\"); break;
                        case '"': sb.Append("\\\""); break;
                        case '\b': sb.Append("\\b"); break;
                        case '\f': sb.Append("\\f"); break;
                        case '\n': sb.Append("\\n"); break;
                        case '\r': sb.Append("\\r"); break;
                        case '\t': sb.Append("\\t"); break;
                        default:
                            if (c < 0x20)
                            {
                                sb.Append("\\u00");
                                sb.Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                            }
                            else
                            {
                                sb.Append(c);
                            }
                            break;
                    }
                }
            }
            sb.Append('"');
        }
    }

    public sealed class PreflightWin32State
    {
        public int SessionId;
        public string WinSta;
        public string ThreadDesktop;
        public bool ConnectOk;
        public int ConnectState;
        public bool InfoExOk;
        public int InfoExBytes;
        public int Level;
        public int SessionFlags;
        public bool InputDesktopOk;
        public string InputDesktopName;
        public int InputDesktopError;
    }

    /// <summary>Medium-IL pre-flight gate: interactive-session probe plus the runner ACL / manifest walk.</summary>
    public static class PreflightNative
    {
        public const string DefaultRunnerPath = @"C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1";
        public const int ExpectedRunnerProtocol = 2;

        // SYSTEM, Administrators, NT SERVICE\TrustedInstaller.
        public static readonly string[] TrustedAdminSids =
        {
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        };

        // Generic / maximum-allowed access bits that a granted ACE may carry unmapped.
        private const long RightMaximumAllowed = 0x02000000;
        private const long RightGenericAll = 0x10000000;
        private const long RightGenericWrite = 0x40000000;
        private const string CreatorOwnerSid = "S-1-3-0";
        private const int MaxManifestBytes = 65536;
        private const int MaxManifestJsonDepth = 64;
        private const string OutdatedRunnerMessage = "Runner outdated or incomplete: re-run Install-ElevationRunner.ps1";

        private static readonly object StdoutGate = new object();
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);

        private static readonly long DangerousRightsMask =
            (long)FileSystemRights.WriteData |
            (long)FileSystemRights.AppendData |
            (long)FileSystemRights.WriteExtendedAttributes |
            (long)FileSystemRights.DeleteSubdirectoriesAndFiles |
            (long)FileSystemRights.WriteAttributes |
            (long)FileSystemRights.Delete |
            (long)FileSystemRights.ChangePermissions |
            (long)FileSystemRights.TakeOwnership |
            RightMaximumAllowed | RightGenericAll | RightGenericWrite;

        private const AccessControlSections AclSections = AccessControlSections.Owner | AccessControlSections.Access;

        internal static void WriteStdoutLine(string line)
        {
            byte[] bytes = Utf8NoBom.GetBytes((line ?? string.Empty) + "\n");
            lock (StdoutGate)
            {
                Stream stdout = Console.OpenStandardOutput();
                stdout.Write(bytes, 0, bytes.Length);
                stdout.Flush();
            }
        }

        // ---------------------------------------------------------------- session probe

        private static string GetUserObjectName(IntPtr hObj)
        {
            if (hObj == IntPtr.Zero) return string.Empty;
            byte[] buf = new byte[512];
            uint needed;
            if (!NativeMethods.GetUserObjectInformationW(hObj, NativeMethods.UOI_NAME, buf, (uint)buf.Length, out needed))
            {
                if (needed <= (uint)buf.Length || needed > 65536) return string.Empty;
                buf = new byte[needed];
                if (!NativeMethods.GetUserObjectInformationW(hObj, NativeMethods.UOI_NAME, buf, (uint)buf.Length, out needed)) return string.Empty;
            }
            int charBytes = (int)needed;
            if (charBytes >= 2 && buf[charBytes - 2] == 0 && buf[charBytes - 1] == 0) charBytes -= 2;
            return charBytes <= 0 ? string.Empty : Encoding.Unicode.GetString(buf, 0, charBytes);
        }

        public static PreflightWin32State ProbeSessionState()
        {
            PreflightWin32State st = new PreflightWin32State();
            st.SessionId = Process.GetCurrentProcess().SessionId;
            st.WinSta = GetUserObjectName(NativeMethods.GetProcessWindowStation());
            st.ThreadDesktop = GetUserObjectName(NativeMethods.GetThreadDesktop(NativeMethods.GetCurrentThreadId()));

            IntPtr pConn = IntPtr.Zero;
            uint connBytes = 0;
            try
            {
                st.ConnectOk = NativeMethods.WTSQuerySessionInformationW(IntPtr.Zero, NativeMethods.WTS_CURRENT_SESSION, NativeMethods.WTSConnectState, out pConn, out connBytes);
                st.ConnectState = (st.ConnectOk && pConn != IntPtr.Zero && connBytes >= 4) ? Marshal.ReadInt32(pConn, 0) : -1;
            }
            finally
            {
                if (pConn != IntPtr.Zero) NativeMethods.WTSFreeMemory(pConn);
            }

            IntPtr pEx = IntPtr.Zero;
            uint exBytes = 0;
            try
            {
                st.InfoExOk = NativeMethods.WTSQuerySessionInformationW(IntPtr.Zero, NativeMethods.WTS_CURRENT_SESSION, NativeMethods.WTSSessionInfoEx, out pEx, out exBytes);
                st.InfoExBytes = unchecked((int)exBytes);
                bool usable = st.InfoExOk && pEx != IntPtr.Zero && exBytes >= 20;
                st.Level = usable ? Marshal.ReadInt32(pEx, 0) : -1;
                st.SessionFlags = usable ? Marshal.ReadInt32(pEx, 16) : -1;
            }
            finally
            {
                if (pEx != IntPtr.Zero) NativeMethods.WTSFreeMemory(pEx);
            }

            IntPtr hInput = NativeMethods.OpenInputDesktop(0, false, NativeMethods.DESKTOP_READOBJECTS);
            if (hInput == IntPtr.Zero)
            {
                st.InputDesktopOk = false;
                st.InputDesktopName = string.Empty;
                st.InputDesktopError = Marshal.GetLastWin32Error();
            }
            else
            {
                try
                {
                    st.InputDesktopOk = true;
                    st.InputDesktopName = GetUserObjectName(hInput);
                }
                finally
                {
                    NativeMethods.CloseDesktop(hInput);
                }
            }
            return st;
        }

        public static PreflightResult EvaluateSession(PreflightWin32State s)
        {
            if (s.SessionId == 0)
                return PreflightResult.NotInteractive("SessionId is 0 (non-interactive Services session).");
            if (!string.Equals(s.WinSta, "WinSta0", StringComparison.Ordinal))
                return PreflightResult.NotInteractive("Window station is '" + s.WinSta + "' (expected 'WinSta0').");
            if (!string.Equals(s.ThreadDesktop, "Default", StringComparison.Ordinal))
                return PreflightResult.NotInteractive("Thread desktop is '" + s.ThreadDesktop + "' (expected 'Default').");
            if (!s.ConnectOk || s.ConnectState != 0)
                return PreflightResult.NotInteractive("WTSConnectState is " + s.ConnectState + " (ok=" + s.ConnectOk + "; expected 0 WTSActive).");
            if (!s.InfoExOk || s.InfoExBytes < 20 || s.Level != 1 || s.SessionFlags != 1)
            {
                string flags = s.SessionFlags == 0 ? "0 (WTS_SESSIONSTATE_LOCK)"
                    : s.SessionFlags == -1 ? "0xFFFFFFFF (WTS_SESSIONSTATE_UNKNOWN)"
                    : s.SessionFlags.ToString(CultureInfo.InvariantCulture);
                return PreflightResult.NotInteractive("WTSSessionInfoEx validation failed (ok=" + s.InfoExOk + ", bytes=" + s.InfoExBytes + ", level=" + s.Level + ", sessionFlags=" + flags + ").");
            }
            if (!s.InputDesktopOk || !string.Equals(s.InputDesktopName, "Default", StringComparison.Ordinal))
            {
                string note = s.InputDesktopError == 5
                    ? "ERROR_ACCESS_DENIED (5): input desktop is locked on Winlogon or another Secure Desktop"
                    : "name='" + s.InputDesktopName + "', err=" + s.InputDesktopError;
                return PreflightResult.NotInteractive("OpenInputDesktop check failed (" + note + ").");
            }
            return PreflightResult.Pass("Interactive WinSta0\\Default unlocked.");
        }

        /// <summary>Session-only gate (no ACL walk): used by the reminder.</summary>
        public static PreflightResult CheckSession()
        {
            return EvaluateSession(ProbeSessionState());
        }

        /// <summary>Full gate: interactive session, then the runner path / ACL / manifest verification.</summary>
        public static PreflightResult Check(string runnerPath)
        {
            try
            {
                PreflightResult session = CheckSession();
                if (!session.Ok) return session;
                PreflightResult runner = CheckRunner(runnerPath, TrustedAdminSids, TrustedAdminSids, DefaultProgramFilesDirs(), ExpectedRunnerProtocol);
                return runner.Ok ? PreflightResult.Pass("Interactive WinSta0\\Default unlocked and runner ACL verified.") : runner;
            }
            catch (Exception ex)
            {
                return PreflightResult.RunnerInvalid("Preflight check failed: " + ex.Message);
            }
        }

        private static string[] DefaultProgramFilesDirs()
        {
            return new string[]
            {
                Environment.GetEnvironmentVariable("ProgramFiles"),
                Environment.GetEnvironmentVariable("ProgramFiles(x86)")
            };
        }

        // ---------------------------------------------------------------- runner ACL walk

        public static bool HasZoneIdentifier(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return false;
            IntPtr h = NativeMethods.CreateFileW(filePath + ":Zone.Identifier", NativeMethods.GENERIC_READ, NativeMethods.FILE_SHARE_ALL, IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == NativeMethods.INVALID_HANDLE_VALUE || h == IntPtr.Zero) return false;
            NativeMethods.CloseHandle(h);
            return true;
        }

        /// <summary>
        /// Verifies the runner path (canonical local drive path, no reparse points, trusted owners, no non-admin
        /// write/ACL ACEs, no Deny ACEs, no Zone.Identifier ADS) and the runner.json protocol / SHA-256 manifest.
        /// Trusted SID sets and Program Files roots are parameters so tests can inject them.
        /// </summary>
        public static PreflightResult CheckRunner(string runnerPath, string[] trustedOwnerSids, string[] trustedWriteSids, string[] programFilesDirs, int expectedProtocol)
        {
            try
            {
                string error = ValidateRunner(runnerPath, trustedOwnerSids ?? TrustedAdminSids, trustedWriteSids ?? TrustedAdminSids, programFilesDirs ?? DefaultProgramFilesDirs(), expectedProtocol);
                return error == null
                    ? PreflightResult.Pass("Runner path, ancestry, raw-SID ACLs, and protocol manifest verified.")
                    : PreflightResult.RunnerInvalid(error);
            }
            catch (Exception ex)
            {
                return PreflightResult.RunnerInvalid("RunnerPath '" + runnerPath + "' validation error: " + ex.Message);
            }
        }

        private static bool IsDriveLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        private static bool ContainsSid(string[] sids, string sid)
        {
            foreach (string s in sids)
            {
                if (string.Equals(s, sid, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static string ValidateRunner(string path, string[] ownerSids, string[] writeSids, string[] programFilesDirs, int expectedProtocol)
        {
            string q = "RunnerPath '" + path + "' ";
            if (string.IsNullOrWhiteSpace(path)) return "RunnerPath must not be empty.";
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return q + "must not be a UNC or device path.";
            if (path.Length < 3 || !IsDriveLetter(path[0]) || path[1] != ':' || path[2] != '\\')
                return q + @"must be an absolute local drive path (e.g. C:\...).";
            string tail = path.Substring(2);
            if (path.Length > 3 && tail.Contains(@"\\")) return q + @"must not contain redundant '\\' separators.";
            if (path.Length > 2 && tail.Contains(":")) return q + "must not contain extra ':' characters or alternate data stream suffixes.";
            if (path.Contains("/")) return q + "must use canonical backslashes only.";
            if (path.Length > 3 && path.EndsWith("\\", StringComparison.Ordinal)) return q + "must not end with a trailing backslash.";

            string[] rawParts = path.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string part in rawParts)
            {
                if (part == ".." || part == ".") return q + "must not contain '.' or '..' traversal segments.";
            }
            foreach (string part in rawParts)
            {
                // Also covers a trailing space/dot on the whole path (it is always on the last segment).
                if (part != part.TrimEnd(' ', '.')) return q + "must not contain path segments with trailing spaces or dots.";
            }

            string fullPath = Path.GetFullPath(path).TrimEnd('\\');
            string root = Path.GetPathRoot(fullPath);
            if (root.Length != 3 || !IsDriveLetter(root[0]) || root[1] != ':' || root[2] != '\\')
                return "Unsupported drive root '" + root + "' for " + q.TrimEnd() + ".";
            DriveType driveType = new DriveInfo(root).DriveType;
            if (driveType == DriveType.Network || driveType == DriveType.Unknown)
                return q + "resides on disallowed drive type '" + driveType + "'.";

            List<string> segments = new List<string>();
            segments.Add(root);
            string acc = root.TrimEnd('\\');
            foreach (string part in fullPath.Substring(root.Length).Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                acc = acc + "\\" + part;
                segments.Add(acc);
            }
            if (segments.Count < 2) return q + "cannot be a drive root.";

            List<string> programFiles = new List<string>();
            foreach (string pf in programFilesDirs)
            {
                if (!string.IsNullOrWhiteSpace(pf)) programFiles.Add(Path.GetFullPath(pf).TrimEnd('\\'));
            }

            for (int i = 0; i < segments.Count; i++)
            {
                string seg = segments[i];
                bool isRoot = (i == 0);
                bool isLeaf = (i == segments.Count - 1);
                bool isImmediateParent = (i == segments.Count - 2);

                if (isLeaf)
                {
                    if (!File.Exists(seg)) return "Runner file does not exist: '" + seg + "'.";
                    string leafError = CheckLeaf(seg, ownerSids, writeSids);
                    if (leafError != null) return leafError;
                    continue;
                }

                if (!Directory.Exists(seg)) return "Runner ancestor directory does not exist: '" + seg + "'.";
                if ((File.GetAttributes(seg) & FileAttributes.ReparsePoint) != 0)
                    return "ReparsePoint detected at path segment '" + seg + "'.";

                DirectorySecurity acl = Directory.GetAccessControl(seg, AclSections);
                string ownerSid = acl.GetOwner(typeof(SecurityIdentifier)).Value;
                if (!ContainsSid(ownerSids, ownerSid)) return "Untrusted owner SID '" + ownerSid + "' on '" + seg + "'.";
                if (isImmediateParent && !acl.AreAccessRulesProtected)
                    return "ACL inheritance must be disabled on immediate parent directory '" + seg + "'.";

                foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    string sid = rule.IdentityReference.Value;
                    if (rule.AccessControlType != AccessControlType.Allow)
                        return "Disallowed " + rule.AccessControlType + " ACE for SID '" + sid + "' on '" + seg + "'.";
                    if (isRoot && segments.Count > 2) continue;
                    if (ContainsSid(writeSids, sid)) continue;
                    if (!isImmediateParent && !isRoot && sid == CreatorOwnerSid &&
                        (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 &&
                        ContainsSid(programFiles.ToArray(), seg.TrimEnd('\\')))
                        continue;
                    if ((RightsOf(rule) & DangerousRightsMask) != 0)
                        return "Non-admin write/ACL ACE for SID '" + sid + "' (" + rule.FileSystemRights + ") on '" + seg + "'.";
                }
            }

            return CheckManifest(fullPath, ownerSids, writeSids, expectedProtocol);
        }

        private static long RightsOf(FileSystemAccessRule rule)
        {
            return unchecked((uint)(int)rule.FileSystemRights);
        }

        /// <summary>Leaf file checks (runner, RunnerNative.cs, runner.json): no reparse point, trusted owner, no write ACEs, no ADS.</summary>
        private static string CheckLeaf(string leafPath, string[] ownerSids, string[] writeSids)
        {
            FileAttributes attrs = File.GetAttributes(leafPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0) return "ReparsePoint detected at path segment '" + leafPath + "'.";
            if ((attrs & FileAttributes.Directory) != 0) return "Runner artifact '" + leafPath + "' is unexpectedly a directory.";

            FileSecurity acl = File.GetAccessControl(leafPath, AclSections);
            string owner = acl.GetOwner(typeof(SecurityIdentifier)).Value;
            if (!ContainsSid(ownerSids, owner)) return "Untrusted owner SID '" + owner + "' on '" + leafPath + "'.";
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                string sid = rule.IdentityReference.Value;
                if (rule.AccessControlType != AccessControlType.Allow)
                    return "Disallowed " + rule.AccessControlType + " ACE for SID '" + sid + "' on '" + leafPath + "'.";
                if (ContainsSid(writeSids, sid)) continue;
                if ((RightsOf(rule) & DangerousRightsMask) != 0)
                    return "Non-admin write/ACL ACE for SID '" + sid + "' (" + rule.FileSystemRights + ") on '" + leafPath + "'.";
            }
            if (HasZoneIdentifier(leafPath)) return "Runner file '" + leafPath + "' has blocked Zone.Identifier alternate data stream.";
            return null;
        }

        private static bool IsHexDigit(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private static bool IsSha256Hex(string s)
        {
            if (s == null || s.Length != 64) return false;
            for (int i = 0; i < s.Length; i++)
            {
                if (!IsHexDigit(s[i])) return false;
            }
            return true;
        }

        private static string Sha256Hex(string path)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(path))).Replace("-", string.Empty);
            }
        }

        // ---------------------------------------------------------------- pure char-by-char runner.json parser

        private static void SkipJsonWhitespace(string json, ref int pos)
        {
            while (pos < json.Length)
            {
                char c = json[pos];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
                else break;
            }
        }

        private static bool TryReadJsonString(string json, ref int pos, out string value)
        {
            value = null;
            if (pos >= json.Length || json[pos] != '"') return false;
            pos++;

            StringBuilder sb = new StringBuilder();
            while (pos < json.Length)
            {
                char c = json[pos++];
                if (c == '"')
                {
                    value = sb.ToString();
                    return true;
                }
                if (c < 0x20) return false;
                if (c == '\\')
                {
                    if (pos >= json.Length) return false;
                    char esc = json[pos++];
                    switch (esc)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (pos + 4 > json.Length) return false;
                            int code = 0;
                            for (int i = 0; i < 4; i++)
                            {
                                char h = json[pos++];
                                if (!IsHexDigit(h)) return false;
                                int nibble = (h >= '0' && h <= '9') ? (h - '0')
                                    : (h >= 'a' && h <= 'f') ? (h - 'a' + 10)
                                    : (h - 'A' + 10);
                                code = (code << 4) | nibble;
                            }
                            sb.Append((char)code);
                            break;
                        default:
                            return false;
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
            return false;
        }

        private static bool TryReadExactJsonInteger(string json, ref int pos, out long value)
        {
            value = 0;
            int start = pos;
            if (pos < json.Length && json[pos] == '-') pos++;
            if (pos >= json.Length) return false;

            char first = json[pos];
            if (first == '0')
            {
                pos++;
                if (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') return false;
            }
            else if (first >= '1' && first <= '9')
            {
                pos++;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }
            else
            {
                return false;
            }

            if (pos < json.Length)
            {
                char next = json[pos];
                if (next == '.' || next == 'e' || next == 'E') return false;
            }

            string token = json.Substring(start, pos - start);
            return long.TryParse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
        }

        private static bool TrySkipJsonNumber(string json, ref int pos)
        {
            if (pos < json.Length && json[pos] == '-') pos++;
            if (pos >= json.Length) return false;

            char first = json[pos];
            if (first == '0')
            {
                pos++;
                if (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') return false;
            }
            else if (first >= '1' && first <= '9')
            {
                pos++;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }
            else
            {
                return false;
            }

            if (pos < json.Length && json[pos] == '.')
            {
                pos++;
                if (pos >= json.Length || json[pos] < '0' || json[pos] > '9') return false;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }

            if (pos < json.Length && (json[pos] == 'e' || json[pos] == 'E'))
            {
                pos++;
                if (pos < json.Length && (json[pos] == '+' || json[pos] == '-')) pos++;
                if (pos >= json.Length || json[pos] < '0' || json[pos] > '9') return false;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }

            return true;
        }

        private static bool TrySkipLiteral(string json, ref int pos, string literal)
        {
            if (pos + literal.Length > json.Length) return false;
            if (string.CompareOrdinal(json, pos, literal, 0, literal.Length) != 0) return false;
            pos += literal.Length;
            return true;
        }

        private static bool TrySkipJsonValue(string json, ref int pos, int depth)
        {
            if (depth > MaxManifestJsonDepth) return false;
            SkipJsonWhitespace(json, ref pos);
            if (pos >= json.Length) return false;

            char c = json[pos];
            if (c == '"')
            {
                string ignored;
                return TryReadJsonString(json, ref pos, out ignored);
            }
            if (c == '{') return TrySkipJsonObject(json, ref pos, depth + 1);
            if (c == '[') return TrySkipJsonArray(json, ref pos, depth + 1);
            if (c == 't') return TrySkipLiteral(json, ref pos, "true");
            if (c == 'f') return TrySkipLiteral(json, ref pos, "false");
            if (c == 'n') return TrySkipLiteral(json, ref pos, "null");
            if (c == '-' || (c >= '0' && c <= '9')) return TrySkipJsonNumber(json, ref pos);
            return false;
        }

        private static bool TrySkipJsonArray(string json, ref int pos, int depth)
        {
            if (depth > MaxManifestJsonDepth) return false;
            if (pos >= json.Length || json[pos] != '[') return false;
            pos++;
            SkipJsonWhitespace(json, ref pos);
            if (pos < json.Length && json[pos] == ']')
            {
                pos++;
                return true;
            }
            while (true)
            {
                if (!TrySkipJsonValue(json, ref pos, depth)) return false;
                SkipJsonWhitespace(json, ref pos);
                if (pos >= json.Length) return false;
                if (json[pos] == ']')
                {
                    pos++;
                    return true;
                }
                if (json[pos] != ',') return false;
                pos++;
            }
        }

        private static bool TrySkipJsonObject(string json, ref int pos, int depth)
        {
            if (depth > MaxManifestJsonDepth) return false;
            if (pos >= json.Length || json[pos] != '{') return false;
            pos++;
            SkipJsonWhitespace(json, ref pos);
            if (pos < json.Length && json[pos] == '}')
            {
                pos++;
                return true;
            }
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            while (true)
            {
                SkipJsonWhitespace(json, ref pos);
                string key;
                if (!TryReadJsonString(json, ref pos, out key)) return false;
                if (!seen.Add(key)) return false;
                SkipJsonWhitespace(json, ref pos);
                if (pos >= json.Length || json[pos] != ':') return false;
                pos++;
                if (!TrySkipJsonValue(json, ref pos, depth)) return false;
                SkipJsonWhitespace(json, ref pos);
                if (pos >= json.Length) return false;
                if (json[pos] == '}')
                {
                    pos++;
                    return true;
                }
                if (json[pos] != ',') return false;
                pos++;
            }
        }

        private static bool TryParseRunnerManifest(string jsonText, out long protocol, out string runnerSha, out string nativeSha)
        {
            protocol = 0;
            runnerSha = null;
            nativeSha = null;
            if (string.IsNullOrEmpty(jsonText)) return false;

            int pos = 0;
            SkipJsonWhitespace(jsonText, ref pos);
            if (pos >= jsonText.Length || jsonText[pos] != '{') return false;
            pos++;

            SkipJsonWhitespace(jsonText, ref pos);
            if (pos < jsonText.Length && jsonText[pos] == '}') return false;

            bool hasProtocol = false;
            bool hasRunnerSha = false;
            bool hasNativeSha = false;
            HashSet<string> seenKeys = new HashSet<string>(StringComparer.Ordinal);

            while (true)
            {
                SkipJsonWhitespace(jsonText, ref pos);
                string key;
                if (!TryReadJsonString(jsonText, ref pos, out key)) return false;
                if (!seenKeys.Add(key)) return false;

                SkipJsonWhitespace(jsonText, ref pos);
                if (pos >= jsonText.Length || jsonText[pos] != ':') return false;
                pos++;
                SkipJsonWhitespace(jsonText, ref pos);

                if (string.Equals(key, "protocol", StringComparison.Ordinal))
                {
                    if (!TryReadExactJsonInteger(jsonText, ref pos, out protocol)) return false;
                    hasProtocol = true;
                }
                else if (string.Equals(key, "runnerSha256", StringComparison.Ordinal))
                {
                    if (!TryReadJsonString(jsonText, ref pos, out runnerSha)) return false;
                    hasRunnerSha = true;
                }
                else if (string.Equals(key, "nativeSha256", StringComparison.Ordinal))
                {
                    if (!TryReadJsonString(jsonText, ref pos, out nativeSha)) return false;
                    hasNativeSha = true;
                }
                else
                {
                    if (!TrySkipJsonValue(jsonText, ref pos, 1)) return false;
                }

                SkipJsonWhitespace(jsonText, ref pos);
                if (pos >= jsonText.Length) return false;
                if (jsonText[pos] == '}')
                {
                    pos++;
                    break;
                }
                if (jsonText[pos] != ',') return false;
                pos++;
            }

            SkipJsonWhitespace(jsonText, ref pos);
            if (pos != jsonText.Length) return false;
            return hasProtocol && hasRunnerSha && hasNativeSha;
        }

        /// <summary>runner.json completeness + protocol match + SHA-256 of the runner and RunnerNative.cs.</summary>
        private static string CheckManifest(string runnerFullPath, string[] ownerSids, string[] writeSids, int expectedProtocol)
        {
            string runnerDir = Path.GetDirectoryName(runnerFullPath);
            string nativeCsPath = Path.Combine(runnerDir, "RunnerNative.cs");
            string manifestPath = Path.Combine(runnerDir, "runner.json");
            if (!File.Exists(nativeCsPath) || !File.Exists(manifestPath)) return OutdatedRunnerMessage;

            foreach (string sibling in new string[] { nativeCsPath, manifestPath })
            {
                string siblingError = CheckLeaf(sibling, ownerSids, writeSids);
                if (siblingError != null) return siblingError;
            }

            byte[] manifestBytes = File.ReadAllBytes(manifestPath);
            if (manifestBytes.Length == 0 || manifestBytes.Length > MaxManifestBytes) return OutdatedRunnerMessage;
            string manifestText;
            try
            {
                manifestText = new UTF8Encoding(false, true).GetString(manifestBytes);
            }
            catch
            {
                return OutdatedRunnerMessage;
            }

            long protocol;
            string runnerSha;
            string nativeSha;
            if (!TryParseRunnerManifest(manifestText, out protocol, out runnerSha, out nativeSha))
                return OutdatedRunnerMessage;
            if (protocol != expectedProtocol)
                return OutdatedRunnerMessage;
            if (!IsSha256Hex(runnerSha) || !IsSha256Hex(nativeSha)) return OutdatedRunnerMessage;
            if (!string.Equals(Sha256Hex(runnerFullPath), runnerSha, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Sha256Hex(nativeCsPath), nativeSha, StringComparison.OrdinalIgnoreCase))
                return OutdatedRunnerMessage;
            return null;
        }
    }
}
