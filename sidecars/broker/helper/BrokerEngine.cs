using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace AgentElevation
{
    public sealed class BrokerRequestData
    {
        public string RequestId = string.Empty;
        public string Mode = string.Empty;
        public string CallerPlugin = string.Empty;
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

    public sealed partial class BrokerEngine : IDisposable
    {
        private const int DECISION_NONE = 0;
        private const int DECISION_PROCEED = 1;
        private const int DECISION_DENY = 2;
        private const int DECISION_TIMEOUT = 3;
        private const int DECISION_CANCEL = 4;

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
        private readonly object _disposeLock = new object();
        private int _disposedFlag = 0;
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
        private int _uacCompleted = 0;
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
                try { NativeMethods.SetProcessDpiAwarenessContext(new IntPtr(NativeMethods.DPI_CONTEXT_SYSTEM_AWARE)); } catch { }
                try { Application.EnableVisualStyles(); } catch { }
                try { Application.SetCompatibleTextRenderingDefault(false); } catch { }
            }
        }

        public static float GetSystemDpiScale()
        {
            try
            {
                uint dpi = NativeMethods.GetDpiForSystem();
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

        private void EmitRunnerError(string requestId, string code, string detail)
        {
            if (TryClaimTerminal()) Emit("runner_error", requestId, "code", code, "detail", detail);
        }

        private static void EmitPreflight(string requestId, PreflightResult pf)
        {
            Emit("preflight_result", requestId, "ok", pf.Ok, "code", pf.Code, "exitCode", pf.ExitCode, "detail", pf.Detail);
        }

        private void EmitClick1Decision(string requestId, string decision)
        {
            if (decision == "deny" || decision == "timeout") TryClaimTerminal();
            Emit("click1_decision", requestId, "decision", decision);
            if (decision != "proceed") SafeSet(_doneEvent);
        }

        private void SafeSet(ManualResetEventSlim ev)
        {
            lock (_disposeLock)
            {
                if (_disposedFlag != 0 || ev == null) return;
                try { ev.Set(); } catch (ObjectDisposedException) { }
            }
        }

        private void SafeSet(AutoResetEvent ev)
        {
            lock (_disposeLock)
            {
                if (_disposedFlag != 0 || ev == null) return;
                try { ev.Set(); } catch (ObjectDisposedException) { }
            }
        }

        private void SafeReset(ManualResetEventSlim ev)
        {
            lock (_disposeLock)
            {
                if (_disposedFlag != 0 || ev == null) return;
                try { ev.Reset(); } catch (ObjectDisposedException) { }
            }
        }

        private bool SafeIsSet(ManualResetEventSlim ev)
        {
            lock (_disposeLock)
            {
                if (_disposedFlag != 0 || ev == null) return true;
                try { return ev.IsSet; } catch (ObjectDisposedException) { return true; }
            }
        }

        private static void ReleaseUiDone(ManualResetEventSlim uiDone, int[] uiDoneRefs)
        {
            if (uiDone != null && uiDoneRefs != null && Interlocked.Decrement(ref uiDoneRefs[0]) == 0)
            {
                try { uiDone.Dispose(); } catch { }
            }
        }

        public void Dispose()
        {
            if (Interlocked.CompareExchange(ref _shuttingDown, 1, 0) == 0)
            {
                DisposeActivePipe();
                CloseClick1FormAsync();
                CloseReminderFormAsync();
            }
            lock (_disposeLock)
            {
                if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
                try { _workEvent.Set(); } catch { }
                try { _doneEvent.Set(); } catch { }
                try { _shutdownOrEofEvent.Set(); } catch { }
                try { _proceedSignal.Set(); } catch { }
                try { _uacDoneEvent.Set(); } catch { }
                try { _reminderClosedEvent.Set(); } catch { }

                try { _workEvent.Dispose(); } catch { }
                try { _doneEvent.Dispose(); } catch { }
                try { _shutdownOrEofEvent.Dispose(); } catch { }
                try { _proceedSignal.Dispose(); } catch { }
                try { _uacDoneEvent.Dispose(); } catch { }
                try { _reminderClosedEvent.Dispose(); } catch { }
            }
            DisposeActivePipe();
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
            Form f = CurrentForm(ref _click1Form);
            CloseFormAsync(f, delegate()
            {
                _allowClick1Close = true;
                if (_countdownTimer != null)
                {
                    try { _countdownTimer.Stop(); } catch { }
                }
                try { if (!f.IsDisposed) f.Hide(); } catch { }
            });
        }

        private void CloseReminderFormAsync()
        {
            CloseFormAsync(CurrentForm(ref _reminderForm), null);
        }

        private static void BringToFront(Form f)
        {
            IntPtr h = f.Handle;
            if (NativeMethods.IsIconic(h)) NativeMethods.ShowWindow(h, NativeMethods.SW_RESTORE);
            else if (!NativeMethods.IsWindowVisible(h)) NativeMethods.ShowWindow(h, NativeMethods.SW_SHOWNORMAL);
            if (f.TopMost)
            {
                NativeMethods.SetWindowPos(h, NativeMethods.HWND_TOPMOST, 0, 0, 0, 0, NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
            }
            try
            {
                NativeMethods.SetForegroundWindow(h);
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
                    NativeMethods.ShowWindow(hwnd, NativeMethods.SW_HIDE);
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

        private void TriggerShutdown()
        {
            SafeSet(_shutdownOrEofEvent);
            if (Interlocked.CompareExchange(ref _shuttingDown, 1, 0) != 0)
            {
                SafeSet(_workEvent);
                return;
            }
            DisposeActivePipe();
            CloseClick1FormAsync();
            CloseReminderFormAsync();
            SafeSet(_doneEvent);
            SafeSet(_workEvent);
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
                            TriggerShutdown();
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
                    TriggerShutdown();
                }
            });
            t.IsBackground = true;
            t.Name = "BrokerStdinReader";
            t.Start();
        }

        public void HandleStdinCommand(string cmd, Dictionary<string, object> msg)
        {
            if (Volatile.Read(ref _shuttingDown) != 0 || Volatile.Read(ref _disposedFlag) != 0) return;
            string reqId = GetDictString(msg, "requestId");
            BrokerRequestData active = Volatile.Read(ref _activeRequest);
            bool match = active != null && (reqId.Length == 0 || string.Equals(reqId, active.RequestId, StringComparison.Ordinal));
            switch (cmd)
            {
                case "shutdown":
                    TriggerShutdown();
                    break;

                case "start_request":
                    Interlocked.CompareExchange(ref _activeRequest, ParseRequestData(msg), null);
                    _workQueue.Enqueue(msg);
                    SafeSet(_workEvent);
                    break;

                case "show_reminder":
                    _workQueue.Enqueue(msg);
                    SafeSet(_workEvent);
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
            SafeSet(_doneEvent);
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
            int[] uiDoneRefs = new int[] { 1 };

            try
            {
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
                            if (!StartRequestInitialPhase(activeReq, uiDone, uiDoneRefs)) requestCompleted = true;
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
            finally
            {
                ReleaseUiDone(uiDone, uiDoneRefs);
            }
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

            SafeReset(_reminderClosedEvent);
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
                    SafeSet(_reminderClosedEvent);
                });
            return true;
        }

        // ------------------------------------------------------------------ request: Click-1 phase

        /// <returns>true when the Click-1 UI was started; false when the request completed immediately.</returns>
        private bool StartRequestInitialPhase(BrokerRequestData req, ManualResetEventSlim uiDone, int[] uiDoneRefs)
        {
            Interlocked.Exchange(ref _uacCompleted, 0);
            Func<bool> finish = delegate() { SafeSet(_doneEvent); uiDone.Set(); return false; };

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

            SafeReset(_proceedSignal);
            SafeSet(_uacDoneEvent);
            _proceedModalHwnd = IntPtr.Zero;
            _proceedUiHandled = 0;
            _click1ShownFired = false;

            Interlocked.Increment(ref uiDoneRefs[0]);
            try
            {
                StartStaModal(
                    "BrokerClick1Ui",
                    IsAborted,
                    delegate() { return BuildClick1Form(req); },
                    delegate(Form f) { _click1Form = f; },
                    delegate()
                    {
                        if (!SafeIsSet(_proceedSignal) && !SafeIsSet(_doneEvent))
                        {
                            if (Volatile.Read(ref _decisionState) == DECISION_NONE)
                            {
                                EmitRunnerError(req.RequestId, "RUNNER_ERROR", "Click-1 UI exited unexpectedly.");
                            }
                            SafeSet(_doneEvent);
                        }
                        try { uiDone.Set(); } catch (ObjectDisposedException) { }
                        ReleaseUiDone(uiDone, uiDoneRefs);
                    });
            }
            catch
            {
                ReleaseUiDone(uiDone, uiDoneRefs);
                throw;
            }
            return true;
        }

        private void LaunchPreUacAndBackgroundUac(BrokerRequestData req)
        {
            try { NativeMethods.AllowSetForegroundWindow(NativeMethods.ASFW_ANY); } catch { }

            PreflightResult pf = RunCheck(() => _runnerCheck(req.RunnerPath));
            if (IsStopping())
            {
                CloseClick1FormAsync();
                SafeSet(_doneEvent);
                return;
            }
            EmitPreflight(req.RequestId, pf);
            if (!pf.Ok || IsStopping())
            {
                TryClaimTerminal();
                CloseClick1FormAsync();
                SafeSet(_doneEvent);
                return;
            }

            SafeReset(_uacDoneEvent);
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
                    if (!IsStopping()) EmitRunnerError(req.RequestId, "RUNNER_ERROR", ex.Message);
                }
                finally
                {
                    CloseClick1FormAsync();
                    SafeSet(_doneEvent);
                    SafeSet(_uacDoneEvent);
                }
            });
            uacThread.IsBackground = true;
            uacThread.SetApartmentState(ApartmentState.STA);
            uacThread.Start();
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
            SafeSet(_proceedSignal);
        }

        // ------------------------------------------------------------------ request parsing

        public static BrokerRequestData ParseRequestData(Dictionary<string, object> msg)
        {
            BrokerRequestData r = new BrokerRequestData();
            r.RequestId = GetDictString(msg, "requestId");
            r.Mode = GetDictString(msg, "mode");
            r.CallerPlugin = GetDictString(msg, "callerPlugin");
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
                    foreach (object item in seq) list.Add(item == null ? string.Empty : Convert.ToString(item, CultureInfo.InvariantCulture));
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
                if (string.IsNullOrEmpty(r.CallerPlugin)) r.CallerPlugin = GetDictString(attr, "callerPlugin");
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
