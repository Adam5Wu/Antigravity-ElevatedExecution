using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace AgentElevation
{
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

    public sealed partial class BrokerEngine
    {
        private const int MaxFramePayload = 16777216;
        private const uint STILL_ACTIVE = 259;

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

        public static long GetCurrentProcessCreationFileTime()
        {
            long c, e, k, u;
            if (!NativeMethods.GetProcessTimes(NativeMethods.GetCurrentProcess(), out c, out e, out k, out u))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcessTimes failed.");
            }
            return c;
        }

        // SYNC-INVARIANT [SYNC-EE-QUOTE-ARG]: Mirror of EE/runner/RunnerNative.cs:RunnerNative.QuoteCommandLineArg. Keep both implementations in sync.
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
        // END SYNC-INVARIANT [SYNC-EE-QUOTE-ARG]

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

                NativeMethods.SHELLEXECUTEINFOW sei = new NativeMethods.SHELLEXECUTEINFOW();
                sei.cbSize = Marshal.SizeOf(typeof(NativeMethods.SHELLEXECUTEINFOW));
                sei.fMask = NativeMethods.SEE_MASK_NOCLOSEPROCESS | NativeMethods.SEE_MASK_NOASYNC | NativeMethods.SEE_MASK_FLAG_NO_UI;
                sei.hwnd = modalHwnd;
                sei.lpVerb = "runas";
                sei.lpFile = psExe;
                sei.lpParameters = parameters;
                sei.lpDirectory = Environment.SystemDirectory;
                sei.nShow = req.NormalWindow ? NativeMethods.SW_SHOWNORMAL : NativeMethods.SW_SHOWMINNOACTIVE;

                bool launched = NativeMethods.ShellExecuteExW(ref sei);
                Interlocked.Exchange(ref _uacCompleted, 1);
                CloseClick1FormAsync();
                hProcess = sei.hProcess;
                if (!launched)
                {
                    int winErr = Marshal.GetLastWin32Error();
                    DisposeActivePipe();
                    if (!IsStopping())
                    {
                        if (winErr == NativeMethods.ERROR_CANCELLED)
                        {
                            if (TryClaimTerminal()) Emit("uac_denied", req.RequestId);
                        }
                        else
                        {
                            EmitRunnerError(req.RequestId, "RUNNER_ERROR", "ShellExecuteExW failed with Win32 error " + winErr);
                        }
                    }
                    return;
                }

                Emit("uac_approved", req.RequestId);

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
                        int preCode = (hProcess != IntPtr.Zero && NativeMethods.GetExitCodeProcess(hProcess, out rawExit)) ? unchecked((int)rawExit) : 1204;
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
                if (hProcess != IntPtr.Zero) NativeMethods.CloseHandle(hProcess);
                CloseClick1FormAsync();
                SafeSet(_doneEvent);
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
            }
            catch (ObjectDisposedException)
            {
            }

            if (Volatile.Read(ref _killed) != 0) return 1207;
            if (IsStopping()) return 1201;

            bool hasProcExit = false;
            int procExit = 0;
            if (hProcess != IntPtr.Zero)
            {
                NativeMethods.WaitForSingleObject(hProcess, 10000);
                uint rawProcExit;
                if (NativeMethods.GetExitCodeProcess(hProcess, out rawProcExit) && rawProcExit != STILL_ACTIVE)
                {
                    procExit = unchecked((int)rawProcExit);
                    hasProcExit = true;
                }
            }

            int finalExit;
            if (hasFrameExit) finalExit = frameExitCode;
            else if (hasErrorFrame && errorCode == "SHA256_MISMATCH") finalExit = 1205;
            else if (hasErrorFrame) finalExit = 1204;
            else if (hasProcExit) finalExit = procExit;
            else finalExit = 1204;

            if (TryClaimTerminal()) Emit("exit", requestId, "exitCode", finalExit);
            return finalExit;
        }
    }
}
