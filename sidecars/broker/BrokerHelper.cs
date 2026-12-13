using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AgentElevation
{
    /// <summary>Single UTF-8 stdout writer + JSON codec shared by every phase (broker JSONL protocol).</summary>
    public static class HelperIo
    {
        private static readonly object Gate = new object();
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16777216 };
        private static Stream _out;

        public static void WriteLine(string line)
        {
            byte[] bytes = Utf8NoBom.GetBytes((line ?? string.Empty) + "\n");
            lock (Gate)
            {
                if (_out == null) _out = Console.OpenStandardOutput();
                _out.Write(bytes, 0, bytes.Length);
                _out.Flush();
            }
        }

        public static void WriteJson(Dictionary<string, object> payload)
        {
            string line;
            lock (Gate) { line = Json.Serialize(payload); }
            WriteLine(line);
        }

        public static object Parse(string json)
        {
            lock (Gate) { return Json.DeserializeObject(json); }
        }

        public static void Flush()
        {
            lock (Gate)
            {
                if (_out != null) { try { _out.Flush(); } catch { } }
            }
        }
    }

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
            return new JavaScriptSerializer().Serialize(ToDictionary());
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
        private const string OutdatedRunnerMessage = "Runner outdated or incomplete: re-run Install-ElevationRunner.ps1";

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

        private const int UOI_NAME = 2;
        private const int WTS_CURRENT_SESSION = -1;
        private const int WTSConnectState = 8;
        private const int WTSSessionInfoEx = 25;
        private const uint DESKTOP_READOBJECTS = 0x0001;
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetProcessWindowStation();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetThreadDesktop(uint dwThreadId);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, byte[] pvInfo, uint nLength, out uint lpnLengthNeeded);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        // ---------------------------------------------------------------- session probe

        private static string GetUserObjectName(IntPtr hObj)
        {
            if (hObj == IntPtr.Zero) return string.Empty;
            byte[] buf = new byte[512];
            uint needed;
            if (!GetUserObjectInformationW(hObj, UOI_NAME, buf, (uint)buf.Length, out needed))
            {
                if (needed <= (uint)buf.Length || needed > 65536) return string.Empty;
                buf = new byte[needed];
                if (!GetUserObjectInformationW(hObj, UOI_NAME, buf, (uint)buf.Length, out needed)) return string.Empty;
            }
            int charBytes = (int)needed;
            if (charBytes >= 2 && buf[charBytes - 2] == 0 && buf[charBytes - 1] == 0) charBytes -= 2;
            return charBytes <= 0 ? string.Empty : Encoding.Unicode.GetString(buf, 0, charBytes);
        }

        public static PreflightWin32State ProbeSessionState()
        {
            PreflightWin32State st = new PreflightWin32State();
            st.SessionId = Process.GetCurrentProcess().SessionId;
            st.WinSta = GetUserObjectName(GetProcessWindowStation());
            st.ThreadDesktop = GetUserObjectName(GetThreadDesktop(GetCurrentThreadId()));

            IntPtr pConn = IntPtr.Zero;
            uint connBytes = 0;
            try
            {
                st.ConnectOk = WTSQuerySessionInformationW(IntPtr.Zero, WTS_CURRENT_SESSION, WTSConnectState, out pConn, out connBytes);
                st.ConnectState = (st.ConnectOk && pConn != IntPtr.Zero && connBytes >= 4) ? Marshal.ReadInt32(pConn, 0) : -1;
            }
            finally
            {
                if (pConn != IntPtr.Zero) WTSFreeMemory(pConn);
            }

            IntPtr pEx = IntPtr.Zero;
            uint exBytes = 0;
            try
            {
                st.InfoExOk = WTSQuerySessionInformationW(IntPtr.Zero, WTS_CURRENT_SESSION, WTSSessionInfoEx, out pEx, out exBytes);
                st.InfoExBytes = unchecked((int)exBytes);
                bool usable = st.InfoExOk && pEx != IntPtr.Zero && exBytes >= 20;
                st.Level = usable ? Marshal.ReadInt32(pEx, 0) : -1;
                st.SessionFlags = usable ? Marshal.ReadInt32(pEx, 16) : -1;
            }
            finally
            {
                if (pEx != IntPtr.Zero) WTSFreeMemory(pEx);
            }

            IntPtr hInput = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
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
                    CloseDesktop(hInput);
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
            IntPtr h = CreateFileW(filePath + ":Zone.Identifier", GENERIC_READ, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == INVALID_HANDLE_VALUE || h == IntPtr.Zero) return false;
            CloseHandle(h);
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
                if (!string.IsNullOrWhiteSpace(pf)) programFiles.Add(pf.TrimEnd('\\'));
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

        private static bool IsSha256Hex(string s)
        {
            if (s == null || s.Length != 64) return false;
            foreach (char c in s)
            {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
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
            Dictionary<string, object> manifest;
            try
            {
                manifest = HelperIo.Parse(new UTF8Encoding(false, true).GetString(manifestBytes)) as Dictionary<string, object>;
            }
            catch
            {
                return OutdatedRunnerMessage;
            }
            object protocol, runnerSha, nativeSha;
            if (manifest == null ||
                !manifest.TryGetValue("protocol", out protocol) ||
                !manifest.TryGetValue("runnerSha256", out runnerSha) ||
                !manifest.TryGetValue("nativeSha256", out nativeSha))
                return OutdatedRunnerMessage;
            if (!(protocol is int || protocol is long) || Convert.ToInt64(protocol, CultureInfo.InvariantCulture) != expectedProtocol)
                return OutdatedRunnerMessage;
            if (!IsSha256Hex(runnerSha as string) || !IsSha256Hex(nativeSha as string)) return OutdatedRunnerMessage;
            if (!string.Equals(Sha256Hex(runnerFullPath), (string)runnerSha, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Sha256Hex(nativeCsPath), (string)nativeSha, StringComparison.OrdinalIgnoreCase))
                return OutdatedRunnerMessage;
            return null;
        }
    }

    public enum DialogThemeMode
    {
        Light = 0,
        Dark = 1,
        HighContrast = 2
    }

    public sealed class DialogTheme
    {
        private static readonly Color DarkAccent = Color.FromArgb(76, 194, 255);
        private static readonly Color LightAccent = Color.FromArgb(0, 122, 204);

        public DialogThemeMode Mode { get; private set; }
        /// <summary>Dark palette: also drives the dark title bar / scrollbars and flat owner-drawn buttons.</summary>
        public bool IsDark { get { return Mode == DialogThemeMode.Dark; } }
        public bool IsHighContrast { get { return Mode == DialogThemeMode.HighContrast; } }

        public Color FormBackColor { get; private set; }
        public Color FormForeColor { get; private set; }
        public Color MutedForeColor { get; private set; }
        public Color PreviewBackColor { get; private set; }
        public Color PreviewForeColor { get; private set; }
        public Color PreviewBorderColor { get; private set; }
        public Color ReasonAccentColor { get; private set; }
        public Color ReasonBannerBackColor { get; private set; }
        public Color ReasonCaptionForeColor { get; private set; }
        public Color ReasonTextForeColor { get; private set; }
        public Color TargetSignedForeColor { get; private set; }
        public Color TargetUnsignedForeColor { get; private set; }
        public Color ButtonBackColor { get; private set; }
        public Color ButtonForeColor { get; private set; }
        public Color ButtonBorderColor { get; private set; }
        public Color ButtonHoverBackColor { get; private set; }
        public Color ButtonDownBackColor { get; private set; }
        public Color ButtonDisabledBackColor { get; private set; }
        public Color ButtonDisabledBorderColor { get; private set; }
        public Color ButtonDisabledForeColor { get; private set; }

        private DialogTheme() { }

        private static bool TryInt64(object v, out long result)
        {
            result = 0;
            if (v is int || v is uint || v is long) { result = Convert.ToInt64(v, CultureInfo.InvariantCulture); return true; }
            if (v is ulong) { result = unchecked((long)(ulong)v); return true; }
            return false;
        }

        public static bool TryParseDwmAccentAbgr(object rawValue, out Color color)
        {
            color = Color.Empty;
            long raw;
            if (!TryInt64(rawValue, out raw)) return false;
            uint abgr = unchecked((uint)raw);
            int r = (int)(abgr & 0xFFu), g = (int)((abgr >> 8) & 0xFFu), b = (int)((abgr >> 16) & 0xFFu);
            if (r == 0 && g == 0 && b == 0) return false;
            color = Color.FromArgb(r, g, b);
            return true;
        }

        public static DialogTheme Create(DialogThemeMode mode)
        {
            return Create(mode, Color.Empty);
        }

        /// <summary>Builds a palette; an empty or pure-black accent falls back to the mode default (HighContrast always uses SystemColors.Highlight).</summary>
        public static DialogTheme Create(DialogThemeMode mode, Color accent)
        {
            bool dark = (mode == DialogThemeMode.Dark);
            Color effectiveAccent = (accent.IsEmpty || (accent.R == 0 && accent.G == 0 && accent.B == 0))
                ? (dark ? DarkAccent : LightAccent)
                : Color.FromArgb(accent.R, accent.G, accent.B);

            DialogTheme t = new DialogTheme();
            t.Mode = mode;
            if (dark)
            {
                t.FormBackColor = Color.FromArgb(32, 32, 32);
                t.FormForeColor = Color.FromArgb(243, 243, 243);
                t.MutedForeColor = Color.FromArgb(176, 176, 176);
                t.PreviewBackColor = Color.FromArgb(26, 26, 26);
                t.PreviewForeColor = Color.FromArgb(243, 243, 243);
                t.PreviewBorderColor = Color.FromArgb(63, 63, 70);
                t.ReasonBannerBackColor = Color.FromArgb(29, 39, 51);
                t.ReasonCaptionForeColor = Color.FromArgb(96, 205, 255);
                t.ReasonTextForeColor = Color.FromArgb(243, 243, 243);
                t.TargetSignedForeColor = Color.FromArgb(74, 222, 128);
                t.TargetUnsignedForeColor = Color.FromArgb(251, 191, 36);
                t.ButtonBackColor = Color.FromArgb(45, 45, 48);
                t.ButtonForeColor = Color.FromArgb(243, 243, 243);
                t.ButtonBorderColor = Color.FromArgb(72, 72, 77);
                t.ButtonHoverBackColor = Color.FromArgb(62, 62, 66);
                t.ButtonDownBackColor = Color.FromArgb(80, 80, 85);
                t.ButtonDisabledBackColor = Color.FromArgb(36, 36, 39);
                t.ButtonDisabledBorderColor = Color.FromArgb(60, 60, 64);
                t.ButtonDisabledForeColor = Color.FromArgb(148, 148, 156);
                t.ReasonAccentColor = effectiveAccent;
                return t;
            }

            // Light palette (also the base of HighContrast).
            t.FormBackColor = SystemColors.Control;
            t.FormForeColor = SystemColors.ControlText;
            t.MutedForeColor = SystemColors.ControlText;
            t.PreviewBackColor = SystemColors.Window;
            t.PreviewForeColor = SystemColors.WindowText;
            t.PreviewBorderColor = SystemColors.ControlDark;
            t.ReasonAccentColor = effectiveAccent;
            t.ReasonBannerBackColor = Color.FromArgb(240, 246, 252);
            t.ReasonCaptionForeColor = Color.FromArgb(0, 95, 168);
            t.ReasonTextForeColor = SystemColors.ControlText;
            t.TargetSignedForeColor = Color.DarkGreen;
            t.TargetUnsignedForeColor = Color.DarkGoldenrod;
            t.ButtonBackColor = SystemColors.Control;
            t.ButtonForeColor = SystemColors.ControlText;
            t.ButtonBorderColor = SystemColors.ControlDark;
            t.ButtonHoverBackColor = SystemColors.Control;
            t.ButtonDownBackColor = SystemColors.Control;
            t.ButtonDisabledBackColor = SystemColors.Control;
            t.ButtonDisabledBorderColor = SystemColors.ControlDark;
            t.ButtonDisabledForeColor = SystemColors.GrayText;
            if (mode == DialogThemeMode.HighContrast)
            {
                t.ReasonAccentColor = SystemColors.Highlight;
                t.ReasonBannerBackColor = SystemColors.Control;
                t.ReasonCaptionForeColor = SystemColors.ControlText;
                t.TargetSignedForeColor = SystemColors.ControlText;
                t.TargetUnsignedForeColor = SystemColors.ControlText;
            }
            return t;
        }

        public static DialogTheme FromRegistryValues(bool isHighContrast, object appsUseLightThemeValue, object dwmAccentAbgrValue)
        {
            if (isHighContrast) return Create(DialogThemeMode.HighContrast);

            long appsUseLight;
            DialogThemeMode mode = (TryInt64(appsUseLightThemeValue, out appsUseLight) && appsUseLight == 0)
                ? DialogThemeMode.Dark
                : DialogThemeMode.Light;
            Color accent;
            return Create(mode, TryParseDwmAccentAbgr(dwmAccentAbgrValue, out accent) ? accent : Color.Empty);
        }

        private static object ReadRegistry(string key, string name)
        {
            try { return Registry.GetValue(key, name, null); } catch { return null; }
        }

        public static DialogTheme ResolveSystem()
        {
            bool highContrast = false;
            try { highContrast = SystemInformation.HighContrast; } catch { }
            return FromRegistryValues(
                highContrast,
                ReadRegistry(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme"),
                ReadRegistry(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\DWM", "AccentColor"));
        }
    }

    /// <summary>Wait handle over a raw handle that is NOT closed on dispose (e.g. a ShellExecuteEx process handle).</summary>
    public sealed class NonOwningWaitHandle : WaitHandle
    {
        public NonOwningWaitHandle(IntPtr rawHandle)
        {
            this.SafeWaitHandle = new SafeWaitHandle(rawHandle, false);
        }
    }

    public static class PipeSecurityFactory
    {
        public const string ExpectedSddl = "D:P(D;;0x1f019f;;;NU)(A;;0x100000;;;OW)(A;;0x1f019f;;;SY)(A;;0x12019b;;;BA)";

        public static PipeSecurity CreateHardenedPipeSecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            ps.SetAccessRuleProtection(true, false);
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-5-2"), PipeAccessRights.FullControl, AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-3-4"), PipeAccessRights.Synchronize, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-5-18"), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-5-32-544"), PipeAccessRights.ReadWrite, AccessControlType.Allow));

            string sddl = ps.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            if (!string.Equals(sddl, ExpectedSddl, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Hardened PipeSecurity SDDL mismatch: " + sddl);
            }
            return ps;
        }

        public static NamedPipeServerStream CreateHardenedServer(string pipeName)
        {
            return new NamedPipeServerStream(pipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 65536, 0, CreateHardenedPipeSecurity());
        }
    }

    public sealed class BrokerRequestData
    {
        public string RequestId = string.Empty;
        public string RunnerPath = PreflightNative.DefaultRunnerPath;
        public string ManifestFile = string.Empty;
        public string ManifestSha256 = string.Empty;
        public bool NormalWindow = false;
        public int Click1TimeoutSeconds = 300;
        public string Reason = string.Empty;
        public string WorkDir = string.Empty;
        public string[] Args = new string[0];
        public string ScriptPreview = string.Empty;
        public bool ScriptTruncated = false;
        public bool HasTargetMeta = false;
        public string TargetPath = string.Empty;
        public string TargetSubsystem = string.Empty;
        public string TargetPublisher = string.Empty;
        public bool IsSubagent = false;
        public string AttributionRole = string.Empty;
        public string AttributionAgentLabel = string.Empty;
        public string Workspace = string.Empty;
        public string ConversationId = string.Empty;
        public string StepIndex = string.Empty;
        public string ToolCallId = string.Empty;
    }

    public sealed class BrokerEngine
    {
        private const int DECISION_NONE = 0;
        private const int DECISION_PROCEED = 1;
        private const int DECISION_DENY = 2;
        private const int DECISION_TIMEOUT = 3;
        private const int DECISION_CANCEL = 4;

        private const int SW_HIDE = 0;
        private const int SW_SHOWNORMAL = 1;
        private const int SW_SHOWMINNOACTIVE = 7;
        private const int SW_RESTORE = 9;
        private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        private const uint SWP_NOSIZE = 0x0001;
        private const uint SWP_NOMOVE = 0x0002;
        private const uint SWP_NOACTIVATE = 0x0010;
        private const uint SEE_MASK_NOCLOSEPROCESS = 0x00000040;
        private const uint SEE_MASK_NOASYNC = 0x00000100;
        private const uint SEE_MASK_FLAG_NO_UI = 0x00000400;
        private const int ERROR_CANCELLED = 1223;
        private const int ASFW_ANY = -1;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE: forms are sized from the system DPI (GetDpiForSystem) with
        // AutoScaleMode.None, so a per-monitor context would mis-size them on a secondary monitor with a
        // different DPI. System-aware is the safe choice: Windows bitmap-scales instead of cropping.
        private const int DPI_CONTEXT_SYSTEM_AWARE = -2;
        private const int MaxFramePayload = 16777216;

        private static class Fonts
        {
            public static readonly Font Body = new Font("Segoe UI", 9.5F, FontStyle.Regular);
            public static readonly Font Bold8 = new Font("Segoe UI", 8F, FontStyle.Bold);
            public static readonly Font Bold9 = new Font("Segoe UI", 9F, FontStyle.Bold);
            public static readonly Font Bold95 = new Font("Segoe UI", 9.5F, FontStyle.Bold);
            public static readonly Font Bold105 = new Font("Segoe UI", 10.5F, FontStyle.Bold);
            public static readonly Font Bold11 = new Font("Segoe UI", 11F, FontStyle.Bold);
            public static readonly Font Header = new Font("Segoe UI", 12F, FontStyle.Bold);
            public static readonly Font Mono9 = new Font("Consolas", 9F, FontStyle.Regular);
            public static readonly Font Mono95 = new Font("Consolas", 9.5F, FontStyle.Regular);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHELLEXECUTEINFOW
        {
            public int cbSize;
            public uint fMask;
            public IntPtr hwnd;
            public string lpVerb;
            public string lpFile;
            public string lpParameters;
            public string lpDirectory;
            public int nShow;
            public IntPtr hInstApp;
            public IntPtr lpIDList;
            public string lpClass;
            public IntPtr hkeyClass;
            public uint dwHotKey;
            public IntPtr hIconOrMonitor;
            public IntPtr hProcess;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool AllowSetForegroundWindow(int dwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern uint GetDpiForSystem();

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ShellExecuteExW(ref SHELLEXECUTEINFOW lpExecInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime, out long lpExitTime, out long lpKernelTime, out long lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string pszSubAppName, string pszSubIdList);

        private static int _dpiInitialized = 0;
        private static readonly DateTime UnixEpochUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        private readonly Func<string, PreflightResult> _runnerCheck;
        private readonly Func<PreflightResult> _sessionCheck;
        private readonly Func<BrokerRequestData, string, PipeSecurity, IntPtr, int> _uacLauncher;

        private readonly ConcurrentQueue<Dictionary<string, object>> _workQueue = new ConcurrentQueue<Dictionary<string, object>>();
        private readonly AutoResetEvent _workEvent = new AutoResetEvent(false);
        private readonly ManualResetEventSlim _doneEvent = new ManualResetEventSlim(false);
        private readonly ManualResetEventSlim _shutdownOrEofEvent = new ManualResetEventSlim(false);
        private readonly ManualResetEventSlim _proceedSignal = new ManualResetEventSlim(false);
        private readonly ManualResetEventSlim _uacDoneEvent = new ManualResetEventSlim(true);
        private readonly ManualResetEventSlim _reminderClosedEvent = new ManualResetEventSlim(true);
        private readonly object _pipeLock = new object();
        private readonly object _formLock = new object();
        private IntPtr _proceedModalHwnd = IntPtr.Zero;

        private NamedPipeServerStream _activePipe = null;
        private Form _click1Form = null;
        private Form _reminderForm = null;
        private Button _proceedButton = null;
        private Button _denyButton = null;
        private Label _statusLabel = null;
        private System.Windows.Forms.Timer _countdownTimer = null;
        private bool _allowClick1Close = false;
        private bool _click1ShownFired = false;

        private BrokerRequestData _activeRequest = null;
        private int _decisionState = DECISION_NONE;
        private int _proceedUiHandled = 0;
        private int _terminalEmitted = 0;
        private int _runnerConnected = 0;
        private int _cancelled = 0;
        private int _killed = 0;
        private int _shuttingDown = 0;
        private int _reminderOpen = 0;

        public BrokerEngine() : this(null, null) { }

        /// <param name="runnerCheck">Full pre-flight for a runner path (default: PreflightNative.Check). When supplied it also
        /// replaces the reminder's session-only check (called with null).</param>
        /// <param name="uacLauncher">Replaces the ShellExecuteEx UAC launcher (test seam; default null = real UAC).</param>
        public BrokerEngine(Func<string, PreflightResult> runnerCheck, Func<BrokerRequestData, string, PipeSecurity, IntPtr, int> uacLauncher)
        {
            _runnerCheck = runnerCheck ?? PreflightNative.Check;
            _sessionCheck = (runnerCheck != null) ? (Func<PreflightResult>)(() => runnerCheck(null)) : PreflightNative.CheckSession;
            _uacLauncher = uacLauncher;
        }

        public static Func<string, PreflightResult> ConstantPreflight(PreflightResult result)
        {
            return rp => result;
        }

        public static Func<BrokerRequestData, string, PipeSecurity, IntPtr, int> ConstantUacLauncher(int exitCode)
        {
            return (req, pipe, security, hwnd) => exitCode;
        }

        // ------------------------------------------------------------------ process helpers

        public static void EnsureDpiAwareness()
        {
            if (Interlocked.CompareExchange(ref _dpiInitialized, 1, 0) == 0)
            {
                try { SetProcessDpiAwarenessContext(new IntPtr(DPI_CONTEXT_SYSTEM_AWARE)); } catch { }
                try { Application.EnableVisualStyles(); } catch { }
                try { Application.SetCompatibleTextRenderingDefault(false); } catch { }
            }
        }

        public static float GetSystemDpiScale()
        {
            try
            {
                uint dpi = GetDpiForSystem();
                if (dpi >= 96u) return dpi / 96.0F;
            }
            catch { }
            try
            {
                using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                {
                    if (g.DpiX >= 96.0F) return g.DpiX / 96.0F;
                }
            }
            catch { }
            return 1.0F;
        }

        public static long GetUtcNowMs()
        {
            return (DateTime.UtcNow.Ticks - UnixEpochUtc.Ticks) / TimeSpan.TicksPerMillisecond;
        }

        private static int ScalePx(int px, float dpiScale)
        {
            if (px <= 0) return 0;
            return (int)Math.Ceiling(px * (dpiScale < 1.0F ? 1.0F : dpiScale));
        }

        public static long GetCurrentProcessCreationFileTime()
        {
            long c, e, k, u;
            if (!GetProcessTimes(GetCurrentProcess(), out c, out e, out k, out u))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcessTimes failed.");
            }
            return c;
        }

        public static string QuoteArg(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            if (arg.IndexOfAny(new char[] { ' ', '\t', '\n', '\r', '\v', '"' }) < 0) return arg;
            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int bs = 0;
            foreach (char ch in arg)
            {
                if (ch == '\\') { bs++; }
                else if (ch == '"')
                {
                    sb.Append('\\', bs * 2 + 1);
                    sb.Append('"');
                    bs = 0;
                }
                else
                {
                    if (bs > 0) { sb.Append('\\', bs); bs = 0; }
                    sb.Append(ch);
                }
            }
            if (bs > 0) sb.Append('\\', bs * 2);
            sb.Append('"');
            return sb.ToString();
        }

        // ------------------------------------------------------------------ events

        public static void EmitJson(Dictionary<string, object> payload)
        {
            HelperIo.WriteJson(payload);
        }

        /// <summary>Emits one JSONL event; <paramref name="kv"/> is a flat key, value, key, value... list.</summary>
        private static void Emit(string ev, string requestId, params object[] kv)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["event"] = ev;
            if (!string.IsNullOrEmpty(requestId)) d["requestId"] = requestId;
            for (int i = 0; i + 1 < kv.Length; i += 2) d[(string)kv[i]] = kv[i + 1];
            HelperIo.WriteJson(d);
        }

        private static void EmitRunnerError(string requestId, string code, string detail)
        {
            Emit("runner_error", requestId, "code", code, "detail", detail);
        }

        private static void EmitPreflight(string requestId, PreflightResult pf)
        {
            Emit("preflight_result", requestId, "ok", pf.Ok, "code", pf.Code, "exitCode", pf.ExitCode, "detail", pf.Detail);
        }

        private void EmitClick1Decision(string requestId, string decision)
        {
            if (decision == "deny" || decision == "timeout") TryClaimTerminal();
            Emit("click1_decision", requestId, "decision", decision);
            if (decision != "proceed") _doneEvent.Set();
        }

        // ------------------------------------------------------------------ state predicates

        private bool TryClaimTerminal()
        {
            return Interlocked.CompareExchange(ref _terminalEmitted, 1, 0) == 0;
        }

        private bool IsStopping()
        {
            return Volatile.Read(ref _shuttingDown) != 0 || Volatile.Read(ref _cancelled) != 0;
        }

        private static bool IsTerminalDecision(int dec)
        {
            return dec == DECISION_DENY || dec == DECISION_CANCEL || dec == DECISION_TIMEOUT;
        }

        /// <summary>Shutting down, cancelled, or the operator already denied / cancelled / timed out.</summary>
        private bool IsAborted()
        {
            return IsStopping() || IsTerminalDecision(Volatile.Read(ref _decisionState));
        }

        // ------------------------------------------------------------------ form plumbing

        private Form CurrentForm(ref Form field)
        {
            lock (_formLock) { return field; }
        }

        /// <summary>Marshals an action onto the form's UI thread; no-op when the form is gone.</summary>
        private static void PostToForm(Form f, Action action)
        {
            if (f == null || f.IsDisposed || !f.IsHandleCreated) return;
            try { f.BeginInvoke(action); } catch { }
        }

        private static void CloseFormAsync(Form f, Action beforeClose)
        {
            PostToForm(f, delegate()
            {
                if (beforeClose != null) beforeClose();
                if (!f.IsDisposed)
                {
                    try { f.Close(); } catch { }
                }
            });
        }

        private void CloseClick1FormAsync()
        {
            CloseFormAsync(CurrentForm(ref _click1Form), delegate()
            {
                _allowClick1Close = true;
                if (_countdownTimer != null)
                {
                    try { _countdownTimer.Stop(); } catch { }
                }
            });
        }

        private void CloseReminderFormAsync()
        {
            CloseFormAsync(CurrentForm(ref _reminderForm), null);
        }

        private static void BringToFront(Form f)
        {
            IntPtr h = f.Handle;
            if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
            else if (!IsWindowVisible(h)) ShowWindow(h, SW_SHOWNORMAL);
            if (f.TopMost)
            {
                SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            }
            try
            {
                SetForegroundWindow(h);
                f.Activate();
            }
            catch { }
        }

        /// <summary>
        /// Runs a modal form on its own STA thread: DPI awareness, build, handle creation, abort re-check under
        /// the form lock, SW_HIDE (consumes a one-shot STARTUPINFO.wShowWindow, e.g. from Node windowsHide:true,
        /// before Application.Run shows the form), message loop and disposal.
        /// </summary>
        private void StartStaModal(string threadName, Func<bool> aborted, Func<Form> build, Action<Form> register, Action onExit)
        {
            Thread t = new Thread(delegate()
            {
                Form f = null;
                try
                {
                    if (aborted()) return;
                    EnsureDpiAwareness();
                    f = build();
                    IntPtr hwnd = f.Handle;
                    lock (_formLock)
                    {
                        if (aborted())
                        {
                            f.Dispose();
                            f = null;
                            return;
                        }
                        register(f);
                    }
                    ShowWindow(hwnd, SW_HIDE);
                    Application.Run(f);
                }
                finally
                {
                    lock (_formLock) { register(null); }
                    if (f != null && !f.IsDisposed)
                    {
                        try { f.Dispose(); } catch { }
                    }
                    onExit();
                }
            });
            t.Name = threadName;
            t.IsBackground = true;
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        public void DisposeActivePipe()
        {
            NamedPipeServerStream pipe;
            lock (_pipeLock)
            {
                pipe = _activePipe;
                _activePipe = null;
            }
            if (pipe != null)
            {
                try { pipe.Dispose(); } catch { }
            }
        }

        private void TriggerShutdown(bool isEof)
        {
            _shutdownOrEofEvent.Set();
            if (Interlocked.CompareExchange(ref _shuttingDown, 1, 0) != 0)
            {
                _workEvent.Set();
                return;
            }
            DisposeActivePipe();
            CloseClick1FormAsync();
            CloseReminderFormAsync();
            _doneEvent.Set();
            _workEvent.Set();
        }

        // ------------------------------------------------------------------ stdin

        public void StartStdinReaderThread(TextReader customReader)
        {
            Thread t = new Thread(delegate()
            {
                try
                {
                    TextReader reader = customReader ?? new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
                    while (true)
                    {
                        string line = reader.ReadLine();
                        if (line == null)
                        {
                            TriggerShutdown(true);
                            break;
                        }
                        string trimmed = line.Trim();
                        if (trimmed.Length == 0) continue;

                        Dictionary<string, object> msg;
                        try { msg = HelperIo.Parse(trimmed) as Dictionary<string, object>; }
                        catch { continue; }
                        if (msg == null) continue;

                        HandleStdinCommand(GetDictString(msg, "cmd"), msg);
                        if (Volatile.Read(ref _shuttingDown) != 0) break;
                    }
                }
                catch
                {
                    TriggerShutdown(true);
                }
            });
            t.IsBackground = true;
            t.Name = "BrokerStdinReader";
            t.Start();
        }

        public void HandleStdinCommand(string cmd, Dictionary<string, object> msg)
        {
            string reqId = GetDictString(msg, "requestId");
            BrokerRequestData active = Volatile.Read(ref _activeRequest);
            bool match = active != null && (reqId.Length == 0 || string.Equals(reqId, active.RequestId, StringComparison.Ordinal));
            switch (cmd)
            {
                case "shutdown":
                    TriggerShutdown(false);
                    break;

                case "start_request":
                    Interlocked.CompareExchange(ref _activeRequest, ParseRequestData(msg), null);
                    _workQueue.Enqueue(msg);
                    _workEvent.Set();
                    break;

                case "show_reminder":
                    _workQueue.Enqueue(msg);
                    _workEvent.Set();
                    break;

                case "approve":
                    if (match && Interlocked.CompareExchange(ref _decisionState, DECISION_PROCEED, DECISION_NONE) == DECISION_NONE)
                    {
                        CloseWaitFormUpdateOnProceed(true);
                    }
                    break;

                case "deny":
                    if (match && Interlocked.CompareExchange(ref _decisionState, DECISION_DENY, DECISION_NONE) == DECISION_NONE)
                    {
                        EmitClick1Decision(active.RequestId, "deny");
                        CloseClick1FormAsync();
                    }
                    break;

                case "cancel":
                    if (match) AbortActive(ref _cancelled, DECISION_CANCEL, "cancelled", active);
                    break;

                case "kill":
                    if (match) AbortActive(ref _killed, DECISION_NONE, "killed", active);
                    break;
            }
        }

        private void AbortActive(ref int flag, int decision, string ev, BrokerRequestData active)
        {
            Interlocked.Exchange(ref flag, 1);
            Interlocked.CompareExchange(ref _decisionState, decision, DECISION_NONE);
            DisposeActivePipe();
            if (TryClaimTerminal()) Emit(ev, active.RequestId);
            CloseClick1FormAsync();
            _doneEvent.Set();
        }

        private void CloseWaitFormUpdateOnProceed(bool fromSidePanel)
        {
            Form f = CurrentForm(ref _click1Form);
            PostToForm(f, delegate()
            {
                if (!f.IsDisposed && _click1ShownFired && !IsStopping() &&
                    Interlocked.CompareExchange(ref _proceedUiHandled, 1, 0) == 0)
                {
                    OnProceedWonOnUiThread(fromSidePanel);
                }
            });
        }

        // ------------------------------------------------------------------ main loop

        public int RunMainLoop()
        {
            bool hasRequest = false;
            bool requestCompleted = false;
            bool preUacStarted = false;
            bool standaloneReminderStarted = false;
            bool standaloneReminderSkipped = false;
            BrokerRequestData activeReq = null;
            ManualResetEventSlim uiDone = new ManualResetEventSlim(false);

            while (Volatile.Read(ref _shuttingDown) == 0)
            {
                Dictionary<string, object> msg;
                while (Volatile.Read(ref _shuttingDown) == 0 && _workQueue.TryDequeue(out msg))
                {
                    string cmd = GetDictString(msg, "cmd");
                    if (cmd == "start_request" && !hasRequest)
                    {
                        hasRequest = true;
                        activeReq = Volatile.Read(ref _activeRequest) ?? ParseRequestData(msg);
                        Volatile.Write(ref _activeRequest, activeReq);
                        if (!StartRequestInitialPhase(activeReq, uiDone)) requestCompleted = true;
                    }
                    else if (cmd == "show_reminder")
                    {
                        bool startedModal = StartShowReminderPhase(msg);
                        if (!hasRequest)
                        {
                            if (startedModal) standaloneReminderStarted = true;
                            else if (Volatile.Read(ref _reminderOpen) == 0) standaloneReminderSkipped = true;
                        }
                    }
                }

                if (Volatile.Read(ref _shuttingDown) != 0) break;

                if (hasRequest && !requestCompleted && !preUacStarted && _proceedSignal.IsSet)
                {
                    preUacStarted = true;
                    LaunchPreUacAndBackgroundUac(activeReq);
                }

                if (hasRequest && !requestCompleted && _doneEvent.IsSet)
                {
                    if (Volatile.Read(ref _cancelled) != 0 && Volatile.Read(ref _runnerConnected) == 0)
                    {
                        if (!uiDone.IsSet) uiDone.Wait(250);
                        requestCompleted = true;
                    }
                    else if (uiDone.IsSet && (!preUacStarted || _uacDoneEvent.IsSet))
                    {
                        requestCompleted = true;
                    }
                }

                if (requestCompleted) break;

                if (!hasRequest && Volatile.Read(ref _reminderOpen) == 0 &&
                    (standaloneReminderStarted ? _reminderClosedEvent.IsSet : standaloneReminderSkipped))
                {
                    break;
                }

                List<WaitHandle> waits = new List<WaitHandle>(6);
                waits.Add(_workEvent);
                waits.Add(_shutdownOrEofEvent.WaitHandle);
                if (hasRequest && !requestCompleted)
                {
                    if (!preUacStarted && !_proceedSignal.IsSet) waits.Add(_proceedSignal.WaitHandle);
                    if (!uiDone.IsSet) waits.Add(uiDone.WaitHandle);
                    if (!_doneEvent.IsSet) waits.Add(_doneEvent.WaitHandle);
                    if (preUacStarted && !_uacDoneEvent.IsSet) waits.Add(_uacDoneEvent.WaitHandle);
                }
                else if (!hasRequest && standaloneReminderStarted && !_reminderClosedEvent.IsSet)
                {
                    waits.Add(_reminderClosedEvent.WaitHandle);
                }
                WaitHandle.WaitAny(waits.ToArray());
            }

            if (Volatile.Read(ref _shuttingDown) == 0)
            {
                // Brief grace so caller can send shutdown or close stdin without broken-pipe race
                _shutdownOrEofEvent.Wait(200);
            }
            HelperIo.Flush();
            return 0;
        }

        private static PreflightResult RunCheck(Func<PreflightResult> check)
        {
            try
            {
                return check() ?? PreflightResult.RunnerInvalid("Preflight returned an invalid result.");
            }
            catch (Exception ex)
            {
                return PreflightResult.RunnerInvalid("Preflight check failed: " + ex.Message);
            }
        }

        // ------------------------------------------------------------------ reminder

        private bool StartShowReminderPhase(Dictionary<string, object> msg)
        {
            string activeSummary = GetDictString(msg, "activeSummary");
            int queueCount = GetDictInt(msg, "queueCount", 1);

            PreflightResult session = RunCheck(_sessionCheck);
            if (!session.Ok)
            {
                Emit("reminder_skipped", null, "detail", session.Detail);
                return false;
            }
            if (Interlocked.CompareExchange(ref _reminderOpen, 1, 0) != 0)
            {
                Emit("reminder_skipped", null, "detail", "Reminder modal is already open.");
                return false;
            }

            _reminderClosedEvent.Reset();
            StartStaModal(
                "BrokerReminderUi",
                delegate() { return Volatile.Read(ref _shuttingDown) != 0; },
                delegate()
                {
                    Form rf = BuildReminderForm(activeSummary, queueCount);
                    rf.Shown += (s, e) =>
                    {
                        if (Volatile.Read(ref _shuttingDown) != 0)
                        {
                            try { rf.Close(); } catch { }
                            return;
                        }
                        BringToFront(rf);
                        Emit("reminder_shown", null);
                    };
                    rf.FormClosed += (s, e) =>
                    {
                        Interlocked.Exchange(ref _reminderOpen, 0);
                        if (Volatile.Read(ref _shuttingDown) == 0) Emit("reminder_dismissed", null);
                    };
                    return rf;
                },
                delegate(Form f) { _reminderForm = f; },
                delegate()
                {
                    Interlocked.Exchange(ref _reminderOpen, 0);
                    _reminderClosedEvent.Set();
                });
            return true;
        }

        // ------------------------------------------------------------------ request: Click-1 phase

        /// <returns>true when the Click-1 UI was started; false when the request completed immediately.</returns>
        private bool StartRequestInitialPhase(BrokerRequestData req, ManualResetEventSlim uiDone)
        {
            Func<bool> finish = delegate() { _doneEvent.Set(); uiDone.Set(); return false; };

            if (IsAborted()) return finish();
            PreflightResult pf = RunCheck(() => _runnerCheck(req.RunnerPath));
            if (IsStopping()) return finish();

            EmitPreflight(req.RequestId, pf);
            if (!pf.Ok)
            {
                TryClaimTerminal();
                return finish();
            }
            if (IsAborted()) return finish();

            _proceedSignal.Reset();
            _uacDoneEvent.Set();
            _proceedModalHwnd = IntPtr.Zero;
            _proceedUiHandled = 0;
            _click1ShownFired = false;

            StartStaModal(
                "BrokerClick1Ui",
                IsAborted,
                delegate() { return BuildClick1Form(req); },
                delegate(Form f) { _click1Form = f; },
                delegate()
                {
                    if (!_proceedSignal.IsSet && !_doneEvent.IsSet)
                    {
                        if (Volatile.Read(ref _decisionState) == DECISION_NONE && TryClaimTerminal())
                        {
                            EmitRunnerError(req.RequestId, "RUNNER_ERROR", "Click-1 UI exited unexpectedly.");
                        }
                        _doneEvent.Set();
                    }
                    uiDone.Set();
                });
            return true;
        }

        private void LaunchPreUacAndBackgroundUac(BrokerRequestData req)
        {
            try { AllowSetForegroundWindow(ASFW_ANY); } catch { }

            PreflightResult pf = RunCheck(() => _runnerCheck(req.RunnerPath));
            if (IsStopping())
            {
                CloseClick1FormAsync();
                _doneEvent.Set();
                return;
            }
            EmitPreflight(req.RequestId, pf);
            if (!pf.Ok || IsStopping())
            {
                TryClaimTerminal();
                CloseClick1FormAsync();
                _doneEvent.Set();
                return;
            }

            _uacDoneEvent.Reset();
            IntPtr hwndForUac = _proceedModalHwnd;
            Thread uacThread = new Thread(delegate()
            {
                try
                {
                    if (_uacLauncher != null) RunCustomLauncher(req, hwndForUac);
                    else RunUacAndPipeLifecycle(req, hwndForUac);
                }
                catch (Exception ex)
                {
                    if (!IsStopping() && TryClaimTerminal()) EmitRunnerError(req.RequestId, "RUNNER_ERROR", ex.Message);
                }
                finally
                {
                    CloseClick1FormAsync();
                    _doneEvent.Set();
                    _uacDoneEvent.Set();
                }
            });
            uacThread.IsBackground = true;
            uacThread.SetApartmentState(ApartmentState.STA);
            uacThread.Start();
        }

        private void RunCustomLauncher(BrokerRequestData req, IntPtr modalHwnd)
        {
            string pipeName = "ag-elev-" + Guid.NewGuid().ToString("N");
            Emit("uac_started", req.RequestId, "pipeName", pipeName);
            _uacLauncher(req, pipeName, PipeSecurityFactory.CreateHardenedPipeSecurity(), modalHwnd);
        }

        private static void SendWinRtToastBestEffort(string reason)
        {
            try
            {
                Type tXml = Type.GetType("Windows.Data.Xml.Dom.XmlDocument, Windows, ContentType=WindowsRuntime");
                Type tMgr = Type.GetType("Windows.UI.Notifications.ToastNotificationManager, Windows, ContentType=WindowsRuntime");
                Type tNotif = Type.GetType("Windows.UI.Notifications.ToastNotification, Windows, ContentType=WindowsRuntime");
                if (tXml == null || tMgr == null || tNotif == null) return;

                string title = System.Security.SecurityElement.Escape("Elevation Request Approved — Windows UAC Ready");
                string bodyRaw = string.IsNullOrEmpty(reason)
                    ? "Windows UAC approval prompt is ready on your desktop."
                    : "Windows UAC approval prompt is ready (" + reason + ").";
                string xml = "<toast><visual><binding template='ToastGeneric'><text>" + title + "</text><text>" + System.Security.SecurityElement.Escape(bodyRaw) + "</text></binding></visual></toast>";

                object doc = Activator.CreateInstance(tXml);
                System.Reflection.MethodInfo mLoad = tXml.GetMethod("LoadXml", new Type[] { typeof(string) });
                if (mLoad == null) return;
                mLoad.Invoke(doc, new object[] { xml });

                object toast = Activator.CreateInstance(tNotif, new object[] { doc });
                System.Reflection.MethodInfo mCreate = tMgr.GetMethod("CreateToastNotifier", new Type[] { typeof(string) });
                if (mCreate == null) return;
                object notifier = mCreate.Invoke(null, new object[] { "electron.app.Antigravity" });
                if (notifier == null) return;
                System.Reflection.MethodInfo mShow = notifier.GetType().GetMethod("Show", new Type[] { tNotif });
                if (mShow != null) mShow.Invoke(notifier, new object[] { toast });
            }
            catch { }
        }

        private void OnProceedWonOnUiThread(bool fromSidePanel)
        {
            if (_countdownTimer != null)
            {
                try { _countdownTimer.Stop(); } catch { }
            }
            if (_proceedButton != null) _proceedButton.Enabled = false;
            if (_denyButton != null) _denyButton.Enabled = false;
            if (_statusLabel != null) _statusLabel.Text = "Waiting for Windows UAC...";

            Form f = CurrentForm(ref _click1Form);
            IntPtr modalHwnd = IntPtr.Zero;
            if (f != null && !f.IsDisposed)
            {
                modalHwnd = f.Handle;
                f.TopMost = false;
                if (fromSidePanel) BringToFront(f);
            }

            BrokerRequestData proceedReq = _activeRequest;
            if (proceedReq == null) return;

            if (fromSidePanel)
            {
                string reason = proceedReq.Reason;
                Thread toastThread = new Thread(() => SendWinRtToastBestEffort(reason));
                toastThread.IsBackground = true;
                toastThread.Start();
            }

            EmitClick1Decision(proceedReq.RequestId, "proceed");

            // Signal the main loop to run the pre-flight re-check and spawn the STA UAC/pipe thread
            _proceedModalHwnd = modalHwnd;
            _proceedSignal.Set();
        }

        // ------------------------------------------------------------------ UAC + pipe lifecycle

        private void RunUacAndPipeLifecycle(BrokerRequestData req, IntPtr modalHwnd)
        {
            if (IsStopping()) return;

            string pipeName = "ag-elev-" + Guid.NewGuid().ToString("N");
            NamedPipeServerStream pipeServer = null;
            IntPtr hProcess = IntPtr.Zero;

            try
            {
                pipeServer = PipeSecurityFactory.CreateHardenedServer(pipeName);
                lock (_pipeLock)
                {
                    if (IsStopping())
                    {
                        pipeServer.Dispose();
                        return;
                    }
                    _activePipe = pipeServer;
                }

                Emit("uac_started", req.RequestId, "pipeName", pipeName);

                string psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                string parameters = string.Format(
                    CultureInfo.InvariantCulture,
                    "-NoProfile -InputFormat None -OutputFormat Text -ExecutionPolicy Bypass -File {0} -PipeName {1} -CallerPid {2} -CallerStart {3} -ManifestFile {4} -ManifestSha256 {5}",
                    QuoteArg(req.RunnerPath),
                    QuoteArg(pipeName),
                    Process.GetCurrentProcess().Id,
                    GetCurrentProcessCreationFileTime(),
                    QuoteArg(req.ManifestFile),
                    QuoteArg(req.ManifestSha256));

                SHELLEXECUTEINFOW sei = new SHELLEXECUTEINFOW();
                sei.cbSize = Marshal.SizeOf(typeof(SHELLEXECUTEINFOW));
                sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
                sei.hwnd = modalHwnd;
                sei.lpVerb = "runas";
                sei.lpFile = psExe;
                sei.lpParameters = parameters;
                sei.lpDirectory = Environment.SystemDirectory;
                sei.nShow = req.NormalWindow ? SW_SHOWNORMAL : SW_SHOWMINNOACTIVE;

                bool launched = ShellExecuteExW(ref sei);
                hProcess = sei.hProcess;
                if (!launched)
                {
                    int winErr = Marshal.GetLastWin32Error();
                    DisposeActivePipe();
                    if (!IsStopping() && TryClaimTerminal())
                    {
                        if (winErr == ERROR_CANCELLED) Emit("uac_denied", req.RequestId);
                        else EmitRunnerError(req.RequestId, "RUNNER_ERROR", "ShellExecuteExW failed with Win32 error " + winErr);
                    }
                    return;
                }

                // Race the pipe connect ONLY against pre-connect exit of the elevated process (or cancel disposal).
                IAsyncResult connectAr = pipeServer.BeginWaitForConnection(null, null);
                bool preconnectExited = false;
                NonOwningWaitHandle processHandle = (hProcess != IntPtr.Zero) ? new NonOwningWaitHandle(hProcess) : null;
                try
                {
                    WaitHandle[] waits = (processHandle != null)
                        ? new WaitHandle[] { connectAr.AsyncWaitHandle, processHandle }
                        : new WaitHandle[] { connectAr.AsyncWaitHandle };
                    // Process exited first: allow a tiny grace in case the connect completed concurrently.
                    preconnectExited = (WaitHandle.WaitAny(waits) == 1) && !connectAr.AsyncWaitHandle.WaitOne(50);
                }
                finally
                {
                    if (processHandle != null) processHandle.Dispose();
                }

                bool connected = false;
                if (!preconnectExited)
                {
                    try
                    {
                        pipeServer.EndWaitForConnection(connectAr);
                        connected = pipeServer.IsConnected;
                    }
                    catch { }
                }

                if (!connected)
                {
                    DisposeActivePipe();
                    if (preconnectExited && !IsStopping())
                    {
                        uint rawExit;
                        int preCode = (hProcess != IntPtr.Zero && GetExitCodeProcess(hProcess, out rawExit)) ? unchecked((int)rawExit) : 1204;
                        if (TryClaimTerminal()) Emit("runner_preconnect_exit", req.RequestId, "exitCode", preCode);
                    }
                    return;
                }

                Interlocked.Exchange(ref _runnerConnected, 1);
                Emit("runner_connected", req.RequestId);
                CloseClick1FormAsync();
                PumpPipeStreamToEof(pipeServer, req.RequestId, hProcess);
            }
            finally
            {
                DisposeActivePipe();
                if (hProcess != IntPtr.Zero) CloseHandle(hProcess);
                CloseClick1FormAsync();
                _doneEvent.Set();
            }
        }

        private static bool ReadExact(Stream s, byte[] buf, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = s.Read(buf, total, count - total);
                if (n <= 0) return false;
                total += n;
            }
            return true;
        }

        /// <summary>
        /// Pumps runner frames (type byte + LE uint32 length + payload) to JSONL events until EOF and returns
        /// the final exit code (1201 cancelled/shutdown, 1207 killed, 1204 runner error / broken pipe, 1205 SHA mismatch).
        /// </summary>
        public int PumpPipeStreamToEof(Stream pipeStream, string requestId, IntPtr hProcess)
        {
            bool hasFrameExit = false;
            int frameExitCode = 0;
            bool hasErrorFrame = false;
            string errorCode = string.Empty;
            bool pipeBroken = false;

            byte[] hdr = new byte[5];
            try
            {
                while (ReadExact(pipeStream, hdr, 5))
                {
                    byte frameType = hdr[0];
                    uint payloadLenU = BitConverter.ToUInt32(hdr, 1);
                    if (payloadLenU > MaxFramePayload)
                    {
                        throw new InvalidDataException("Frame payload length exceeds 16 MiB: " + payloadLenU);
                    }
                    byte[] payload = new byte[(int)payloadLenU];
                    if (payload.Length > 0 && !ReadExact(pipeStream, payload, payload.Length)) break; // EOF mid-frame

                    switch (frameType)
                    {
                        case 1:
                        case 2:
                            Emit(frameType == 1 ? "stdout" : "stderr", requestId, "text", Encoding.UTF8.GetString(payload));
                            break;
                        case 3:
                            if (payload.Length >= 4)
                            {
                                frameExitCode = BitConverter.ToInt32(payload, 0);
                                hasFrameExit = true;
                            }
                            break;
                        case 4:
                            {
                                string rawErr = Encoding.UTF8.GetString(payload);
                                string code = "RUNNER_ERROR";
                                string detail = rawErr;
                                foreach (string known in new string[] { "SHA256_MISMATCH", "RUNNER_ERROR" })
                                {
                                    if (rawErr.StartsWith(known + ":", StringComparison.Ordinal))
                                    {
                                        code = known;
                                        detail = rawErr.Substring(known.Length + 1);
                                        break;
                                    }
                                }
                                hasErrorFrame = true;
                                errorCode = code;
                                EmitRunnerError(requestId, code, detail);
                                break;
                            }
                        // case 0: heartbeat
                    }
                }
            }
            catch (IOException)
            {
                pipeBroken = true;
            }
            catch (ObjectDisposedException)
            {
                pipeBroken = true;
            }

            if (Volatile.Read(ref _killed) != 0) return 1207;
            if (IsStopping()) return 1201;

            bool hasProcExit = false;
            int procExit = 0;
            if (hProcess != IntPtr.Zero)
            {
                WaitForSingleObject(hProcess, 10000);
                uint rawProcExit;
                if (GetExitCodeProcess(hProcess, out rawProcExit))
                {
                    procExit = unchecked((int)rawProcExit);
                    hasProcExit = true;
                }
            }

            int finalExit;
            if (hasFrameExit) finalExit = frameExitCode;
            else if (hasErrorFrame && errorCode == "SHA256_MISMATCH") finalExit = 1205;
            else if (hasProcExit) finalExit = procExit;
            else finalExit = (hasErrorFrame || pipeBroken) ? 1204 : 0;

            if (TryClaimTerminal()) Emit("exit", requestId, "exitCode", finalExit);
            return finalExit;
        }

        // ------------------------------------------------------------------ WinForms factories

        private static void ApplyDarkTitleBar(Form form, DialogTheme theme)
        {
            if (!theme.IsDark) return;
            form.HandleCreated += (s, e) =>
            {
                try
                {
                    if (form.IsDisposed) return;
                    int useDark = 1;
                    if (DwmSetWindowAttribute(form.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int)) != 0)
                    {
                        DwmSetWindowAttribute(form.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
                    }
                }
                catch { }
            };
        }

        private static void ApplyDarkControlScrollbars(Control ctrl, DialogTheme theme)
        {
            if (!theme.IsDark) return;
            ctrl.HandleCreated += (s, e) =>
            {
                try
                {
                    if (!ctrl.IsDisposed) SetWindowTheme(ctrl.Handle, "DarkMode_Explorer", null);
                }
                catch { }
            };
        }

        private static void ApplyThemedButton(Button btn, DialogTheme theme)
        {
            if (!theme.IsDark)
            {
                btn.FlatStyle = FlatStyle.Standard;
                btn.UseVisualStyleBackColor = true;
                return;
            }
            btn.UseVisualStyleBackColor = false;
            btn.FlatStyle = FlatStyle.Flat;
            btn.BackColor = theme.ButtonBackColor;
            btn.ForeColor = theme.ButtonForeColor;
            btn.FlatAppearance.BorderSize = 1;
            btn.FlatAppearance.BorderColor = theme.ButtonBorderColor;
            btn.FlatAppearance.MouseOverBackColor = theme.ButtonHoverBackColor;
            btn.FlatAppearance.MouseDownBackColor = theme.ButtonDownBackColor;
            btn.Paint += (s, e) =>
            {
                if (btn.Enabled) return;
                Rectangle rect = btn.ClientRectangle;
                using (SolidBrush bgBrush = new SolidBrush(theme.ButtonDisabledBackColor))
                {
                    e.Graphics.FillRectangle(bgBrush, rect);
                }
                if (rect.Width > 1 && rect.Height > 1)
                {
                    using (Pen borderPen = new Pen(theme.ButtonDisabledBorderColor, 1F))
                    {
                        e.Graphics.DrawRectangle(borderPen, 0, 0, rect.Width - 1, rect.Height - 1);
                    }
                }
                TextRenderer.DrawText(e.Graphics, btn.Text, btn.Font, rect, theme.ButtonDisabledForeColor,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.HidePrefix);
            };
        }

        private static Form NewThemedForm(string name, string title, DialogTheme theme)
        {
            Form form = new Form();
            form.SuspendLayout();
            form.Name = name;
            form.Text = title;
            form.TopMost = true;
            form.AutoScaleMode = AutoScaleMode.None;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.MinimizeBox = false;
            form.Font = Fonts.Body;
            form.BackColor = theme.FormBackColor;
            form.ForeColor = theme.FormForeColor;
            ApplyDarkTitleBar(form, theme);
            return form;
        }

        /// <summary>Auto-sizing label; UseCompatibleTextRendering is set here because tests build forms without EnsureDpiAwareness.</summary>
        private static Label NewLabel(string name, string text, Color fore, Padding margin, Font font, int maxWidth)
        {
            Label l = new Label();
            l.UseCompatibleTextRendering = false;
            l.Name = name;
            l.Text = text;
            l.ForeColor = fore;
            l.AutoSize = true;
            l.Margin = margin;
            if (font != null) l.Font = font;
            if (maxWidth > 0) l.MaximumSize = new Size(maxWidth, 0);
            return l;
        }

        private static Button NewButton(string name, string text, Size minSize, Padding padding, DialogTheme theme)
        {
            Button b = new Button();
            b.UseCompatibleTextRendering = false;
            b.Name = name;
            b.Text = text;
            b.AutoSize = true;
            b.MinimumSize = minSize;
            b.Padding = padding;
            ApplyThemedButton(b, theme);
            return b;
        }

        private static void ParseTrackSpec(string spec, Action<SizeType, float> add)
        {
            foreach (string token in spec.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (token == "a") add(SizeType.AutoSize, 0F);
                else if (token == "*") add(SizeType.Percent, 100F);
                else add(SizeType.Absolute, int.Parse(token, CultureInfo.InvariantCulture));
            }
        }

        /// <summary>
        /// Layout table from compact track specs: "a" = auto, "*" = 100%, a number = absolute px
        /// (e.g. cols "4 *", rows "a a *"). <paramref name="autoSize"/> null = fixed size.
        /// </summary>
        private static TableLayoutPanel NewAutoTable(string name, DockStyle dock, AutoSizeMode? autoSize, Padding margin, string cols, string rows)
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.SuspendLayout();
            t.Name = name;
            t.Dock = dock;
            t.Margin = margin;
            if (autoSize.HasValue)
            {
                t.AutoSize = true;
                t.AutoSizeMode = autoSize.Value;
            }
            ParseTrackSpec(cols, (type, v) => t.ColumnStyles.Add(new ColumnStyle(type, v)));
            ParseTrackSpec(rows, (type, v) => t.RowStyles.Add(new RowStyle(type, v)));
            t.ColumnCount = t.ColumnStyles.Count;
            t.RowCount = t.RowStyles.Count;
            return t;
        }

        public static string FormatSha256Grouped(string sha)
        {
            if (string.IsNullOrEmpty(sha)) return string.Empty;
            StringBuilder sb = new StringBuilder(sha.Length + 16);
            for (int i = 0; i < sha.Length; i++)
            {
                if (i > 0 && (i % 4) == 0) sb.Append(' ');
                sb.Append(sha[i]);
            }
            return sb.ToString();
        }

        public static string BuildAttributionLine(BrokerRequestData req)
        {
            string actor;
            if (req.IsSubagent)
                actor = string.IsNullOrEmpty(req.AttributionRole) ? "Subagent" : "Subagent (" + req.AttributionRole + ")";
            else if (!string.IsNullOrEmpty(req.AttributionAgentLabel))
                actor = req.AttributionAgentLabel;
            else
                actor = "Main Agent";

            List<string> meta = new List<string>();
            if (!string.IsNullOrEmpty(req.ConversationId)) meta.Add("conv " + req.ConversationId);
            if (!string.IsNullOrEmpty(req.StepIndex)) meta.Add("step " + req.StepIndex);
            if (!string.IsNullOrEmpty(req.ToolCallId)) meta.Add("tool " + req.ToolCallId);
            string metaStr = (meta.Count > 0) ? " (" + string.Join(", ", meta.ToArray()) + ")" : string.Empty;
            string wsStr = string.IsNullOrEmpty(req.Workspace) ? string.Empty : " from workspace '" + req.Workspace + "'";
            return actor + wsStr + metaStr + " wants to execute elevated:";
        }

        private static string FormatCountdown(int sec)
        {
            if (sec < 0) sec = 0;
            return string.Format(CultureInfo.InvariantCulture, "Auto-cancels in {0:D2}:{1:D2}", sec / 60, sec % 60);
        }

        private static Label AddMetaRow(TableLayoutPanel panel, int row, string key, string val, Font valFont, float dpiScale, DialogTheme theme, out Label keyLabel)
        {
            Func<int, int> S = delegate(int px) { return ScalePx(px, dpiScale); };
            string idx = row.ToString(CultureInfo.InvariantCulture);
            keyLabel = NewLabel("metaKey_" + idx, key, theme.MutedForeColor, new Padding(0, S(2), S(10), S(2)), Fonts.Bold9, 0);
            Label vLbl = NewLabel("metaVal_" + idx, val, theme.FormForeColor, new Padding(0, S(2), 0, S(2)), valFont, S(580));
            panel.Controls.Add(keyLabel, 0, row);
            panel.Controls.Add(vLbl, 1, row);
            return vLbl;
        }

        /// <summary>Click-1 approval form. <paramref name="theme"/> null = system theme; <paramref name="dpiScale"/> 0 = system DPI.</summary>
        public Form BuildClick1Form(BrokerRequestData req, DialogTheme theme = null, float dpiScale = 0F)
        {
            DialogTheme t = theme ?? DialogTheme.ResolveSystem();
            float scale = (dpiScale > 0F) ? dpiScale : GetSystemDpiScale();
            Func<int, int> S = delegate(int px) { return ScalePx(px, scale); };

            _allowClick1Close = false;
            _countdownTimer = null;

            Padding none = new Padding(0);
            Form form = NewThemedForm("Click1Form", "Elevation Request — Google Antigravity", t);
            form.MinimumSize = new Size(S(680), S(560));

            TableLayoutPanel root = NewAutoTable("root", DockStyle.Fill, null, none, "*", "a a * a a");
            root.Padding = new Padding(S(14));

            Panel topScrollHost = new Panel();
            topScrollHost.SuspendLayout();
            topScrollHost.Name = "topScrollHost";
            topScrollHost.Dock = DockStyle.Fill;
            topScrollHost.AutoSize = true;
            topScrollHost.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            topScrollHost.Margin = none;
            ApplyDarkControlScrollbars(topScrollHost, t);

            TableLayoutPanel topPanel = NewAutoTable("topPanel", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "*", "a a a a");

            Label lblHeader = NewLabel("lblHeader", "Elevation Request — Google Antigravity", t.FormForeColor, new Padding(0, 0, 0, S(6)), Fonts.Header, 0);
            topPanel.Controls.Add(lblHeader, 0, 0);
            Label lblAttr = NewLabel("lblAttr", BuildAttributionLine(req), t.MutedForeColor, new Padding(0, 0, 0, S(8)), null, S(730));
            topPanel.Controls.Add(lblAttr, 0, 1);

            TableLayoutPanel reasonBanner = NewAutoTable("reasonBanner", DockStyle.Top, AutoSizeMode.GrowAndShrink, new Padding(0, 0, 0, S(10)), S(4) + " *", "a");
            reasonBanner.CellBorderStyle = TableLayoutPanelCellBorderStyle.None;
            Panel reasonAccent = new Panel();
            reasonAccent.Name = "reasonAccent";
            reasonAccent.Dock = DockStyle.Fill;
            reasonAccent.BackColor = t.ReasonAccentColor;
            reasonAccent.Margin = none;
            reasonBanner.Controls.Add(reasonAccent, 0, 0);

            TableLayoutPanel reasonContent = NewAutoTable("reasonContent", DockStyle.Fill, AutoSizeMode.GrowAndShrink, none, "*", "a a");
            reasonContent.BackColor = t.ReasonBannerBackColor;
            reasonContent.Padding = new Padding(S(10), S(8), S(10), S(8));
            Label lblReasonCaption = NewLabel("lblReasonCaption", "REASON FOR ELEVATION", t.ReasonCaptionForeColor, new Padding(0, 0, 0, S(2)), Fonts.Bold8, 0);
            reasonContent.Controls.Add(lblReasonCaption, 0, 0);
            Label lblReason = NewLabel("lblReason", string.IsNullOrEmpty(req.Reason) ? "(none)" : req.Reason, t.ReasonTextForeColor, none, Fonts.Bold105, S(700));
            reasonContent.Controls.Add(lblReason, 0, 1);
            reasonBanner.Controls.Add(reasonContent, 1, 0);
            topPanel.Controls.Add(reasonBanner, 0, 2);

            TableLayoutPanel metaPanel = NewAutoTable("metaPanel", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "a *", "");
            List<Label> metaKeyLabels = new List<Label>();
            List<Label> metaValLabels = new List<Label>();
            Action<string, string, Font, Color?> addMeta = delegate(string key, string val, Font valFont, Color? valColor)
            {
                Label keyLabel;
                Label valLabel = AddMetaRow(metaPanel, metaKeyLabels.Count, key, val, valFont, scale, t, out keyLabel);
                if (valColor.HasValue) valLabel.ForeColor = valColor.Value;
                metaKeyLabels.Add(keyLabel);
                metaValLabels.Add(valLabel);
            };
            addMeta("WorkDir:", string.IsNullOrEmpty(req.WorkDir) ? "(default)" : req.WorkDir, null, null);
            addMeta("Args:", (req.Args != null && req.Args.Length > 0) ? string.Join(" ", req.Args) : "(none)", null, null);
            if (req.HasTargetMeta)
            {
                string pub = string.IsNullOrEmpty(req.TargetPublisher) ? "Unsigned / Unknown" : req.TargetPublisher;
                string sub = string.IsNullOrEmpty(req.TargetSubsystem) ? "" : " [" + req.TargetSubsystem + "]";
                addMeta("Target:", string.Format("{0}{1} — Publisher: {2}", req.TargetPath, sub, pub), Fonts.Bold95,
                    string.IsNullOrEmpty(req.TargetPublisher) ? t.TargetUnsignedForeColor : t.TargetSignedForeColor);
            }
            addMeta("ManifestSha256:", FormatSha256Grouped(req.ManifestSha256), Fonts.Mono9, null);

            int metaKeyColW = 0;
            foreach (Label kl in metaKeyLabels)
            {
                metaKeyColW = Math.Max(metaKeyColW, kl.PreferredSize.Width + kl.Margin.Horizontal);
            }

            topPanel.Controls.Add(metaPanel, 0, 3);
            topScrollHost.Controls.Add(topPanel);
            root.Controls.Add(topScrollHost, 0, 0);

            Label lblPreviewHdr = NewLabel("lblPreviewHdr",
                req.ScriptTruncated
                    ? "Frozen Script Preview (truncated above 64 KB — inspect the full script in the Elevated Execution Side Panel):"
                    : "Frozen Script Preview (verbatim UTF-8):",
                t.MutedForeColor, new Padding(0, S(8), 0, S(4)), null, 0);
            root.Controls.Add(lblPreviewHdr, 0, 1);

            string normPreview = (req.ScriptPreview ?? string.Empty).Replace("\r\n", "\n").Replace("\n", "\r\n");
            if (normPreview.Length > 65536)
            {
                normPreview = normPreview.Substring(0, 65536) + "\r\n\r\n... [Preview truncated at 64 KB — inspect the full script in the Side Panel] ...";
            }

            Panel previewWrapper = new Panel();
            previewWrapper.SuspendLayout();
            previewWrapper.Name = "previewWrapper";
            previewWrapper.Dock = DockStyle.Fill;
            previewWrapper.Padding = new Padding(1);
            previewWrapper.Margin = none;
            previewWrapper.BackColor = t.PreviewBorderColor;
            previewWrapper.MinimumSize = new Size(0, S(140) + previewWrapper.Padding.Vertical);

            TextBox txtPreview = new TextBox();
            txtPreview.Name = "txtPreview";
            txtPreview.BorderStyle = BorderStyle.None;
            txtPreview.Multiline = true;
            txtPreview.ReadOnly = true;
            txtPreview.ScrollBars = ScrollBars.Both;
            txtPreview.WordWrap = false;
            txtPreview.Font = Fonts.Mono95;
            txtPreview.BackColor = t.PreviewBackColor;
            txtPreview.ForeColor = t.PreviewForeColor;
            txtPreview.Dock = DockStyle.Fill;
            txtPreview.Margin = none;
            txtPreview.MinimumSize = new Size(0, S(140));
            txtPreview.Text = normPreview;
            txtPreview.SelectionStart = 0;
            txtPreview.SelectionLength = 0;
            ApplyDarkControlScrollbars(txtPreview, t);
            previewWrapper.Controls.Add(txtPreview);
            previewWrapper.ResumeLayout(false);
            root.Controls.Add(previewWrapper, 0, 2);

            TableLayoutPanel statusPanel = NewAutoTable("statusPanel", DockStyle.Fill, AutoSizeMode.GrowOnly, new Padding(0, S(8), 0, S(8)), "* a", "a");
            _statusLabel = NewLabel("lblStatus", "Review the script and details above before proceeding.", t.MutedForeColor, new Padding(3), null, 0);
            _statusLabel.Anchor = AnchorStyles.Left;
            Label lblCountdown = NewLabel("lblCountdown", string.Empty, t.FormForeColor, new Padding(3), Fonts.Bold95, 0);
            lblCountdown.Anchor = AnchorStyles.Right;
            int timeoutSec = req.Click1TimeoutSeconds;
            int lastRenderedSec = timeoutSec;
            long click1DeadlineMs = 0;
            lblCountdown.Text = (timeoutSec > 0) ? FormatCountdown(timeoutSec) : "No timeout";
            statusPanel.Controls.Add(_statusLabel, 0, 0);
            statusPanel.Controls.Add(lblCountdown, 1, 0);
            root.Controls.Add(statusPanel, 0, 3);

            FlowLayoutPanel btnPanel = new FlowLayoutPanel();
            btnPanel.SuspendLayout();
            btnPanel.Name = "btnPanel";
            btnPanel.Dock = DockStyle.Fill;
            btnPanel.FlowDirection = FlowDirection.RightToLeft;
            btnPanel.AutoSize = true;
            btnPanel.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            btnPanel.Margin = none;

            _denyButton = NewButton("btnDeny", "Deny", new Size(S(110), S(34)), new Padding(S(8), S(4), S(8), S(4)), t);
            _proceedButton = NewButton("btnProceed", "Proceed → Windows UAC", new Size(S(190), S(34)), new Padding(S(10), S(4), S(10), S(4)), t);
            _proceedButton.Enabled = false; // 300 ms guard against accidental Enter mash
            btnPanel.Controls.Add(_denyButton);
            btnPanel.Controls.Add(_proceedButton);
            root.Controls.Add(btnPanel, 0, 4);

            form.Controls.Add(root);
            form.AcceptButton = null;
            form.CancelButton = _denyButton;

            int lastTopWrapW = -1;
            int lastPreviewWrapW = -1;
            Action<int, int> applyWrapWidths = delegate(int topContentW, int previewContentW)
            {
                int safeTopW = Math.Max(S(240), topContentW);
                if (safeTopW != lastTopWrapW)
                {
                    lastTopWrapW = safeTopW;
                    topPanel.SuspendLayout();
                    reasonContent.SuspendLayout();
                    metaPanel.SuspendLayout();
                    lblHeader.MaximumSize = new Size(safeTopW, 0);
                    lblAttr.MaximumSize = new Size(safeTopW, 0);

                    int reasonWrapW = Math.Max(S(200), safeTopW - S(4) - reasonContent.Padding.Horizontal - S(4));
                    lblReasonCaption.MaximumSize = new Size(reasonWrapW, 0);
                    lblReason.MaximumSize = new Size(reasonWrapW, 0);

                    int metaValW = Math.Max(S(200), safeTopW - metaKeyColW - S(16));
                    foreach (Label vl in metaValLabels) vl.MaximumSize = new Size(metaValW, 0);
                    bool perform = form.IsHandleCreated;
                    metaPanel.ResumeLayout(perform);
                    reasonContent.ResumeLayout(perform);
                    topPanel.ResumeLayout(perform);
                }

                if (previewContentW > 0)
                {
                    int safePrevW = Math.Max(S(240), previewContentW - lblPreviewHdr.Margin.Horizontal);
                    if (safePrevW != lastPreviewWrapW)
                    {
                        lastPreviewWrapW = safePrevW;
                        lblPreviewHdr.MaximumSize = new Size(safePrevW, 0);
                    }
                }
            };

            // Height of everything below the top block at a given content width (preview at its minimum height).
            Func<int, int> reservedBottomH = delegate(int w)
            {
                Size probe = new Size(w, 0);
                return root.Padding.Vertical
                    + lblPreviewHdr.GetPreferredSize(probe).Height + lblPreviewHdr.Margin.Vertical
                    + S(140) + previewWrapper.Padding.Vertical + previewWrapper.Margin.Vertical
                    + statusPanel.GetPreferredSize(probe).Height + statusPanel.Margin.Vertical
                    + btnPanel.GetPreferredSize(probe).Height + btnPanel.Margin.Vertical;
            };

            bool updatingLayout = false;
            Action updateLayout = delegate()
            {
                if (updatingLayout || form.IsDisposed || form.WindowState == FormWindowState.Minimized) return;
                updatingLayout = true;
                try
                {
                    int cw = (form.ClientSize.Width > 0) ? form.ClientSize.Width : S(780);
                    int ch = (form.ClientSize.Height > 0) ? form.ClientSize.Height : S(680);
                    int availW = Math.Max(S(240), cw - root.Padding.Horizontal);
                    applyWrapWidths(availW, availW);

                    int maxTopH = Math.Max(S(120), ch - reservedBottomH(availW));
                    if (topPanel.GetPreferredSize(new Size(availW, 0)).Height > maxTopH)
                    {
                        applyWrapWidths(Math.Max(S(240), availW - SystemInformation.VerticalScrollBarWidth), availW);
                        topScrollHost.AutoScroll = true;
                        topScrollHost.MaximumSize = new Size(0, maxTopH);
                    }
                    else
                    {
                        topScrollHost.AutoScroll = false;
                        topScrollHost.MaximumSize = new Size(0, 0);
                    }
                }
                finally
                {
                    updatingLayout = false;
                }
            };

            // Initial size: content-driven height, then one updateLayout pass (wrap widths + scroll clamp).
            int initClientW = S(780);
            int initAvailW = Math.Max(S(240), initClientW - root.Padding.Horizontal);
            applyWrapWidths(initAvailW, initAvailW);
            int initTopH = topPanel.GetPreferredSize(new Size(initAvailW, 0)).Height;
            int maxClientH = Math.Max(S(560), (int)(Screen.PrimaryScreen.WorkingArea.Height * 0.85));
            form.ClientSize = new Size(initClientW, Math.Min(maxClientH, Math.Max(S(680), initTopH + reservedBottomH(initAvailW) + S(60))));
            updateLayout();

            btnPanel.ResumeLayout(false);
            statusPanel.ResumeLayout(false);
            metaPanel.ResumeLayout(false);
            reasonContent.ResumeLayout(false);
            reasonBanner.ResumeLayout(false);
            topPanel.ResumeLayout(false);
            topScrollHost.ResumeLayout(false);
            root.ResumeLayout(false);
            form.ResumeLayout(false);

            form.SizeChanged += (s, e) =>
            {
                if (updatingLayout || form.IsDisposed || form.WindowState == FormWindowState.Minimized) return;
                if (form.ClientSize.Width <= 0 || form.ClientSize.Height <= 0) return;
                root.SuspendLayout();
                topScrollHost.SuspendLayout();
                updateLayout();
                topScrollHost.ResumeLayout(true);
                root.ResumeLayout(true);
            };

            System.Windows.Forms.Timer guardTimer = new System.Windows.Forms.Timer();
            guardTimer.Interval = 300;
            guardTimer.Tick += (s, e) =>
            {
                guardTimer.Stop();
                guardTimer.Dispose();
                if (Volatile.Read(ref _decisionState) == DECISION_NONE && !_proceedButton.IsDisposed)
                {
                    _proceedButton.Enabled = true;
                }
            };

            if (timeoutSec > 0)
            {
                _countdownTimer = new System.Windows.Forms.Timer();
                _countdownTimer.Interval = 200;
                _countdownTimer.Tick += (s, e) =>
                {
                    if (click1DeadlineMs <= 0) return;
                    long remMs = Math.Max(0L, click1DeadlineMs - GetUtcNowMs());
                    if (remMs <= 0L)
                    {
                        _countdownTimer.Stop();
                        if (lastRenderedSec != 0)
                        {
                            lastRenderedSec = 0;
                            lblCountdown.Text = "Auto-cancels in 00:00";
                        }
                        if (Interlocked.CompareExchange(ref _decisionState, DECISION_TIMEOUT, DECISION_NONE) == DECISION_NONE)
                        {
                            EmitClick1Decision(req.RequestId, "timeout");
                            _allowClick1Close = true;
                            form.Close();
                        }
                        return;
                    }
                    int remSec = (int)Math.Ceiling(remMs / 1000.0);
                    if (remSec != lastRenderedSec)
                    {
                        lastRenderedSec = remSec;
                        lblCountdown.Text = FormatCountdown(remSec);
                    }
                };
            }

            _proceedButton.Click += (s, e) =>
            {
                if (Interlocked.CompareExchange(ref _decisionState, DECISION_PROCEED, DECISION_NONE) == DECISION_NONE &&
                    Interlocked.CompareExchange(ref _proceedUiHandled, 1, 0) == 0)
                {
                    OnProceedWonOnUiThread(false);
                }
            };

            _denyButton.Click += (s, e) =>
            {
                if (Interlocked.CompareExchange(ref _decisionState, DECISION_DENY, DECISION_NONE) == DECISION_NONE)
                {
                    EmitClick1Decision(req.RequestId, "deny");
                    _allowClick1Close = true;
                    form.Close();
                }
            };

            form.Shown += (s, e) =>
            {
                if (IsAborted())
                {
                    _allowClick1Close = true;
                    try { form.Close(); } catch { }
                    return;
                }

                BringToFront(form);
                _click1ShownFired = true;
                if (timeoutSec > 0)
                {
                    click1DeadlineMs = GetUtcNowMs() + (long)timeoutSec * 1000L;
                    Emit("click1_shown", req.RequestId, "click1DeadlineAt", click1DeadlineMs);
                }
                else
                {
                    Emit("click1_shown", req.RequestId);
                }

                if (Volatile.Read(ref _decisionState) == DECISION_PROCEED)
                {
                    if (Interlocked.CompareExchange(ref _proceedUiHandled, 1, 0) == 0)
                    {
                        OnProceedWonOnUiThread(true);
                    }
                    return;
                }

                guardTimer.Start();
                if (_countdownTimer != null) _countdownTimer.Start();
            };

            form.FormClosing += (s, e) =>
            {
                if (_allowClick1Close || IsStopping()) return;
                int current = Volatile.Read(ref _decisionState);
                if (IsTerminalDecision(current)) return;
                if (current == DECISION_NONE)
                {
                    if (Interlocked.CompareExchange(ref _decisionState, DECISION_DENY, DECISION_NONE) == DECISION_NONE)
                    {
                        EmitClick1Decision(req.RequestId, "deny");
                    }
                    return;
                }
                if (current == DECISION_PROCEED && Volatile.Read(ref _runnerConnected) == 0)
                {
                    // Keep modal handle alive while ShellExecuteExW / UAC owns it
                    e.Cancel = true;
                }
            };

            Action disposeTimers = delegate()
            {
                try { guardTimer.Stop(); } catch { }
                try { guardTimer.Dispose(); } catch { }
                if (_countdownTimer != null)
                {
                    try { _countdownTimer.Stop(); } catch { }
                    try { _countdownTimer.Dispose(); } catch { }
                    _countdownTimer = null;
                }
            };
            form.FormClosed += (s, e) => disposeTimers();
            form.Disposed += (s, e) => disposeTimers();

            return form;
        }

        /// <summary>Reminder form. <paramref name="theme"/> null = system theme; <paramref name="dpiScale"/> 0 = system DPI.</summary>
        public Form BuildReminderForm(string activeSummary, int queueCount, DialogTheme theme = null, float dpiScale = 0F)
        {
            DialogTheme t = theme ?? DialogTheme.ResolveSystem();
            float scale = (dpiScale > 0F) ? dpiScale : GetSystemDpiScale();
            Func<int, int> S = delegate(int px) { return ScalePx(px, scale); };

            Padding none = new Padding(0);
            Form form = NewThemedForm("ReminderForm", "Pending Elevation Queue — Google Antigravity", t);
            form.FormBorderStyle = FormBorderStyle.FixedDialog;
            form.MaximizeBox = false;

            int targetClientW = S(500);
            int wrapW = targetClientW - S(32);

            TableLayoutPanel root = NewAutoTable("root", DockStyle.Fill, null, none, "*", "* a");
            root.Padding = new Padding(S(16));

            // Host the scrollable table inside a plain Panel to avoid the .NET 4.8 TableLayoutPanel
            // AutoScroll last-row height explosion bug when clamped.
            Panel scrollHost = new Panel();
            scrollHost.SuspendLayout();
            scrollHost.Name = "scrollHost";
            scrollHost.Dock = DockStyle.Fill;
            scrollHost.Margin = none;
            scrollHost.Padding = none;
            scrollHost.AutoScroll = false;
            ApplyDarkControlScrollbars(scrollHost, t);

            TableLayoutPanel contentTable = NewAutoTable("contentTable", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "*", "a a a");
            contentTable.Padding = none;
            contentTable.Controls.Add(NewLabel("lblTitle",
                string.Format(CultureInfo.InvariantCulture, "Elevation Queue Reminder ({0} waiting)", queueCount),
                t.FormForeColor, new Padding(0, 0, 0, S(8)), Fonts.Bold11, wrapW), 0, 0);
            contentTable.Controls.Add(NewLabel("lblActive",
                "Active elevated task: " + (string.IsNullOrEmpty(activeSummary) ? "(running)" : activeSummary),
                t.FormForeColor, new Padding(0, 0, 0, S(8)), null, wrapW), 0, 1);
            contentTable.Controls.Add(NewLabel("lblHint",
                "Queued requests will present Click-1 approval strictly one-by-one when the active task finishes. Open the Elevated Execution Side Panel to inspect or manage the queue. Closes automatically when the active task finishes or the queue clears.",
                t.MutedForeColor, new Padding(0, 0, 0, S(4)), null, wrapW), 0, 2);
            scrollHost.Controls.Add(contentTable);
            root.Controls.Add(scrollHost, 0, 0);

            FlowLayoutPanel btnPanel = new FlowLayoutPanel();
            btnPanel.SuspendLayout();
            btnPanel.Name = "btnPanel";
            btnPanel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnPanel.FlowDirection = FlowDirection.RightToLeft;
            btnPanel.AutoSize = true;
            btnPanel.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            btnPanel.Margin = new Padding(0, S(8), 0, 0);

            Button btnDismiss = NewButton("btnDismiss", "Dismiss", new Size(S(100), S(32)), new Padding(S(8), S(4), S(8), S(4)), t);
            btnDismiss.Click += (s, e) => form.Close();
            btnPanel.Controls.Add(btnDismiss);
            root.Controls.Add(btnPanel, 0, 1);

            form.Controls.Add(root);
            form.AcceptButton = btnDismiss;
            form.CancelButton = btnDismiss;

            btnPanel.ResumeLayout(false);
            contentTable.ResumeLayout(false);
            scrollHost.ResumeLayout(false);
            root.ResumeLayout(false);

            Size prefContent = contentTable.GetPreferredSize(new Size(wrapW, 0));
            Size prefBtn = btnPanel.GetPreferredSize(new Size(wrapW, 0));
            int prefW = Math.Max(prefContent.Width, prefBtn.Width) + root.Padding.Horizontal;
            int prefH = root.Padding.Vertical + prefContent.Height + btnPanel.Margin.Vertical + prefBtn.Height;
            int maxClientH = Math.Max(S(240), (int)(Screen.PrimaryScreen.WorkingArea.Height * 0.75));
            int clientW = Math.Max(targetClientW, prefW);
            if ((prefH + S(4)) > maxClientH)
            {
                scrollHost.AutoScroll = true;
                clientW += SystemInformation.VerticalScrollBarWidth;
            }
            form.ClientSize = new Size(clientW, Math.Min(maxClientH, Math.Max(S(190), prefH + S(4))));
            form.MinimumSize = form.Size;
            form.ResumeLayout(false);
            return form;
        }

        // ------------------------------------------------------------------ request parsing

        public static BrokerRequestData ParseRequestData(Dictionary<string, object> msg)
        {
            BrokerRequestData r = new BrokerRequestData();
            r.RequestId = GetDictString(msg, "requestId");
            string rp = GetDictString(msg, "runnerPath");
            if (!string.IsNullOrEmpty(rp)) r.RunnerPath = rp;
            r.ManifestFile = GetDictString(msg, "manifestFile");
            r.ManifestSha256 = GetDictString(msg, "manifestSha256");
            r.NormalWindow = GetDictBool(msg, "normalWindow", false);
            r.Click1TimeoutSeconds = GetDictInt(msg, "click1TimeoutSeconds", 300);
            r.Reason = GetDictString(msg, "reason");
            r.WorkDir = GetDictString(msg, "workDir");
            r.ScriptPreview = GetDictString(msg, "scriptPreview");
            r.ScriptTruncated = GetDictBool(msg, "scriptTruncated", false);

            object argsObj;
            if (msg.TryGetValue("args", out argsObj) && argsObj != null && !(argsObj is string))
            {
                System.Collections.IEnumerable seq = argsObj as System.Collections.IEnumerable;
                if (seq != null)
                {
                    List<string> list = new List<string>();
                    foreach (object item in seq) list.Add(item == null ? string.Empty : Convert.ToString(item));
                    r.Args = list.ToArray();
                }
            }

            object tmObj;
            if (msg.TryGetValue("targetMeta", out tmObj) && tmObj is Dictionary<string, object>)
            {
                Dictionary<string, object> tm = (Dictionary<string, object>)tmObj;
                r.HasTargetMeta = true;
                r.TargetPath = GetDictString(tm, "canonicalPath");
                if (string.IsNullOrEmpty(r.TargetPath)) r.TargetPath = GetDictString(tm, "originalPath");
                r.TargetSubsystem = GetDictString(tm, "subsystem");
                r.TargetPublisher = GetDictString(tm, "publisher");
            }

            object attrObj;
            if (msg.TryGetValue("attribution", out attrObj) && attrObj is Dictionary<string, object>)
            {
                Dictionary<string, object> attr = (Dictionary<string, object>)attrObj;
                r.IsSubagent = GetDictBool(attr, "isSubagent", false);
                r.AttributionRole = GetDictString(attr, "role");
                r.AttributionAgentLabel = GetDictString(attr, "agentLabel");
                r.Workspace = GetDictString(attr, "workspace");
                r.ConversationId = GetDictString(attr, "conversationId");
                r.StepIndex = GetDictString(attr, "stepIndex");
                r.ToolCallId = GetDictString(attr, "toolCallId");
            }
            return r;
        }

        private static string GetDictString(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return string.Empty;
            return Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty;
        }

        private static int GetDictInt(Dictionary<string, object> d, string key, int fallback)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return fallback;
            try { return Convert.ToInt32(v, CultureInfo.InvariantCulture); } catch { return fallback; }
        }

        private static bool GetDictBool(Dictionary<string, object> d, string key, bool fallback)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return fallback;
            try { return Convert.ToBoolean(v, CultureInfo.InvariantCulture); } catch { return fallback; }
        }
    }
}
