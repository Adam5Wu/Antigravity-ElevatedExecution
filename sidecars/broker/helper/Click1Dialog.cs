using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace AgentElevation
{
    public sealed partial class BrokerEngine
    {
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
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, dpiScale); };
            string idx = row.ToString(CultureInfo.InvariantCulture);
            keyLabel = WinFormsThemeChrome.NewLabel("metaKey_" + idx, key, theme.MutedForeColor, new Padding(0, S(2), S(10), S(2)), WinFormsThemeChrome.Fonts.Bold9, 0);
            Label vLbl = WinFormsThemeChrome.NewLabel("metaVal_" + idx, val, theme.FormForeColor, new Padding(0, S(2), 0, S(2)), valFont, S(580));
            panel.Controls.Add(keyLabel, 0, row);
            panel.Controls.Add(vLbl, 1, row);
            return vLbl;
        }

        private sealed class Click1LayoutState
        {
            public Form Form;
            public TableLayoutPanel Root;
            public Panel TopScrollHost;
            public TableLayoutPanel TopPanel;
            public Label LblHeader;
            public Label LblAttr;
            public TableLayoutPanel ReasonBanner;
            public TableLayoutPanel ReasonContent;
            public Label LblReasonCaption;
            public Label LblReason;
            public TableLayoutPanel MetaPanel;
            public List<Label> MetaValLabels;
            public int MetaKeyColW;
            public Label LblPreviewHdr;
            public Panel PreviewWrapper;
            public TableLayoutPanel StatusPanel;
            public Label LblCountdown;
            public FlowLayoutPanel BtnPanel;
        }

        private static TableLayoutPanel BuildClick1ReasonBanner(
            BrokerRequestData req,
            DialogTheme t,
            float scale,
            out TableLayoutPanel reasonContent,
            out Label lblReasonCaption,
            out Label lblReason)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };
            Padding none = new Padding(0);

            TableLayoutPanel reasonBanner = WinFormsThemeChrome.NewAutoTable("reasonBanner", DockStyle.Top, AutoSizeMode.GrowAndShrink, new Padding(0, 0, 0, S(10)), S(4) + " *", "a");
            reasonBanner.CellBorderStyle = TableLayoutPanelCellBorderStyle.None;

            Panel reasonAccent = new Panel();
            reasonAccent.Name = "reasonAccent";
            reasonAccent.Dock = DockStyle.Fill;
            reasonAccent.BackColor = t.ReasonAccentColor;
            reasonAccent.Margin = none;
            reasonBanner.Controls.Add(reasonAccent, 0, 0);

            reasonContent = WinFormsThemeChrome.NewAutoTable("reasonContent", DockStyle.Fill, AutoSizeMode.GrowAndShrink, none, "*", "a a");
            reasonContent.BackColor = t.ReasonBannerBackColor;
            reasonContent.Padding = new Padding(S(10), S(8), S(10), S(8));
            lblReasonCaption = WinFormsThemeChrome.NewLabel("lblReasonCaption", "REASON FOR ELEVATION", t.ReasonCaptionForeColor, new Padding(0, 0, 0, S(2)), WinFormsThemeChrome.Fonts.Bold8, 0);
            reasonContent.Controls.Add(lblReasonCaption, 0, 0);
            lblReason = WinFormsThemeChrome.NewLabel("lblReason", string.IsNullOrEmpty(req.Reason) ? "(none)" : req.Reason, t.ReasonTextForeColor, none, WinFormsThemeChrome.Fonts.Bold105, S(700));
            reasonContent.Controls.Add(lblReason, 0, 1);
            reasonBanner.Controls.Add(reasonContent, 1, 0);
            return reasonBanner;
        }

        private static bool IsSignedPublisher(string publisher)
        {
            if (string.IsNullOrWhiteSpace(publisher)) return false;
            if (string.Equals(publisher, "Unsigned", StringComparison.OrdinalIgnoreCase)) return false;
            if (string.Equals(publisher, "Unsigned / Unknown", StringComparison.OrdinalIgnoreCase)) return false;
            if (publisher.StartsWith("Untrusted", StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private static TableLayoutPanel BuildClick1MetaPanel(
            BrokerRequestData req,
            DialogTheme t,
            float scale,
            out List<Label> metaValLabels,
            out int metaKeyColW)
        {
            Padding none = new Padding(0);
            TableLayoutPanel metaPanel = WinFormsThemeChrome.NewAutoTable("metaPanel", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "a *", "");
            List<Label> metaKeyLabels = new List<Label>();
            metaValLabels = new List<Label>();
            List<Label> localVals = metaValLabels;
            Action<string, string, Font, Color?> addMeta = delegate(string key, string val, Font valFont, Color? valColor)
            {
                Label keyLabel;
                Label valLabel = AddMetaRow(metaPanel, metaKeyLabels.Count, key, val, valFont, scale, t, out keyLabel);
                if (valColor.HasValue) valLabel.ForeColor = valColor.Value;
                metaKeyLabels.Add(keyLabel);
                localVals.Add(valLabel);
            };

            addMeta("WorkDir:", string.IsNullOrEmpty(req.WorkDir) ? "(default)" : req.WorkDir, null, null);
            addMeta("Args:", (req.Args != null && req.Args.Length > 0) ? string.Join(" ", req.Args) : "(none)", null, null);
            bool isScriptText = string.Equals(req.Mode, "ScriptText", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(req.Mode, "ScriptBlock", StringComparison.OrdinalIgnoreCase);
            if (isScriptText)
            {
                string caller = string.IsNullOrEmpty(req.CallerPlugin) ? "unknown" : req.CallerPlugin;
                addMeta("Target:", string.Format(CultureInfo.InvariantCulture, "Unsigned script text, requested by {0}", caller), null, null);
            }
            else if (req.HasTargetMeta)
            {
                string pub = string.IsNullOrEmpty(req.TargetPublisher) ? "Unsigned / Unknown" : req.TargetPublisher;
                string sub = string.IsNullOrEmpty(req.TargetSubsystem) ? "" : " [" + req.TargetSubsystem + "]";
                addMeta("Target:", string.Format(CultureInfo.InvariantCulture, "{0}{1} — Publisher: {2}", req.TargetPath, sub, pub), WinFormsThemeChrome.Fonts.Bold95,
                    IsSignedPublisher(req.TargetPublisher) ? t.TargetSignedForeColor : t.TargetUnsignedForeColor);
            }
            addMeta("ManifestSha256:", FormatSha256Grouped(req.ManifestSha256), WinFormsThemeChrome.Fonts.Mono9, null);

            metaKeyColW = 0;
            foreach (Label kl in metaKeyLabels)
            {
                metaKeyColW = Math.Max(metaKeyColW, kl.PreferredSize.Width + kl.Margin.Horizontal);
            }
            return metaPanel;
        }

        private static void BuildClick1TopPanel(BrokerRequestData req, DialogTheme t, float scale, Click1LayoutState state)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };
            Padding none = new Padding(0);

            Panel topScrollHost = new Panel();
            topScrollHost.SuspendLayout();
            topScrollHost.Name = "topScrollHost";
            topScrollHost.Dock = DockStyle.Fill;
            topScrollHost.AutoSize = true;
            topScrollHost.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            topScrollHost.Margin = none;
            WinFormsThemeChrome.ApplyDarkControlScrollbars(topScrollHost, t);

            TableLayoutPanel topPanel = WinFormsThemeChrome.NewAutoTable("topPanel", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "*", "a a a a");

            Label lblHeader = WinFormsThemeChrome.NewLabel("lblHeader", "Elevation Request — Google Antigravity", t.FormForeColor, new Padding(0, 0, 0, S(6)), WinFormsThemeChrome.Fonts.Header, 0);
            topPanel.Controls.Add(lblHeader, 0, 0);
            Label lblAttr = WinFormsThemeChrome.NewLabel("lblAttr", BuildAttributionLine(req), t.MutedForeColor, new Padding(0, 0, 0, S(8)), null, S(730));
            topPanel.Controls.Add(lblAttr, 0, 1);

            TableLayoutPanel reasonContent;
            Label lblReasonCaption;
            Label lblReason;
            TableLayoutPanel reasonBanner = BuildClick1ReasonBanner(req, t, scale, out reasonContent, out lblReasonCaption, out lblReason);
            topPanel.Controls.Add(reasonBanner, 0, 2);

            List<Label> metaValLabels;
            int metaKeyColW;
            TableLayoutPanel metaPanel = BuildClick1MetaPanel(req, t, scale, out metaValLabels, out metaKeyColW);
            topPanel.Controls.Add(metaPanel, 0, 3);

            topScrollHost.Controls.Add(topPanel);

            state.TopScrollHost = topScrollHost;
            state.TopPanel = topPanel;
            state.LblHeader = lblHeader;
            state.LblAttr = lblAttr;
            state.ReasonBanner = reasonBanner;
            state.ReasonContent = reasonContent;
            state.LblReasonCaption = lblReasonCaption;
            state.LblReason = lblReason;
            state.MetaPanel = metaPanel;
            state.MetaValLabels = metaValLabels;
            state.MetaKeyColW = metaKeyColW;
        }

        private static void BuildClick1PreviewPanel(BrokerRequestData req, DialogTheme t, float scale, Click1LayoutState state)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };
            Padding none = new Padding(0);

            Label lblPreviewHdr = WinFormsThemeChrome.NewLabel("lblPreviewHdr",
                req.ScriptTruncated
                    ? "Frozen Script Preview (truncated above 64 KB — inspect the full script in the Elevated Execution Side Panel):"
                    : "Frozen Script Preview (verbatim UTF-8):",
                t.MutedForeColor, new Padding(0, S(8), 0, S(4)), null, 0);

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
            txtPreview.Font = WinFormsThemeChrome.Fonts.Mono95;
            txtPreview.BackColor = t.PreviewBackColor;
            txtPreview.ForeColor = t.PreviewForeColor;
            txtPreview.Dock = DockStyle.Fill;
            txtPreview.Margin = none;
            txtPreview.MinimumSize = new Size(0, S(140));
            txtPreview.Text = normPreview;
            txtPreview.SelectionStart = 0;
            txtPreview.SelectionLength = 0;
            WinFormsThemeChrome.ApplyDarkControlScrollbars(txtPreview, t);
            previewWrapper.Controls.Add(txtPreview);
            previewWrapper.ResumeLayout(false);

            state.LblPreviewHdr = lblPreviewHdr;
            state.PreviewWrapper = previewWrapper;
        }

        private void BuildClick1StatusBar(BrokerRequestData req, DialogTheme t, float scale, Click1LayoutState state)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };

            TableLayoutPanel statusPanel = WinFormsThemeChrome.NewAutoTable("statusPanel", DockStyle.Fill, AutoSizeMode.GrowOnly, new Padding(0, S(8), 0, S(8)), "* a", "a");
            _statusLabel = WinFormsThemeChrome.NewLabel("lblStatus", "Review the script and details above before proceeding.", t.MutedForeColor, new Padding(3), null, 0);
            _statusLabel.Anchor = AnchorStyles.Left;
            Label lblCountdown = WinFormsThemeChrome.NewLabel("lblCountdown", string.Empty, t.FormForeColor, new Padding(3), WinFormsThemeChrome.Fonts.Bold95, 0);
            lblCountdown.Anchor = AnchorStyles.Right;
            int timeoutSec = req.Click1TimeoutSeconds;
            lblCountdown.Text = (timeoutSec > 0) ? FormatCountdown(timeoutSec) : "No timeout";
            statusPanel.Controls.Add(_statusLabel, 0, 0);
            statusPanel.Controls.Add(lblCountdown, 1, 0);

            state.StatusPanel = statusPanel;
            state.LblCountdown = lblCountdown;
        }

        private void BuildClick1ButtonPanel(DialogTheme t, float scale, Click1LayoutState state)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };
            Padding none = new Padding(0);

            FlowLayoutPanel btnPanel = new FlowLayoutPanel();
            btnPanel.SuspendLayout();
            btnPanel.Name = "btnPanel";
            btnPanel.Dock = DockStyle.Fill;
            btnPanel.FlowDirection = FlowDirection.RightToLeft;
            btnPanel.AutoSize = true;
            btnPanel.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            btnPanel.Margin = none;

            _denyButton = WinFormsThemeChrome.NewButton("btnDeny", "Deny", new Size(S(110), S(34)), new Padding(S(8), S(4), S(8), S(4)), t);
            _proceedButton = WinFormsThemeChrome.NewButton("btnProceed", "Proceed → Windows UAC", new Size(S(190), S(34)), new Padding(S(10), S(4), S(10), S(4)), t);
            _proceedButton.Enabled = false; // 300 ms guard against accidental Enter mash
            btnPanel.Controls.Add(_denyButton);
            btnPanel.Controls.Add(_proceedButton);

            state.BtnPanel = btnPanel;
        }

        private void WireClick1FormLifecycle(BrokerRequestData req, float scale, Click1LayoutState st)
        {
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };

            int lastTopWrapW = -1;
            int lastPreviewWrapW = -1;
            Action<int, int> applyWrapWidths = delegate(int topContentW, int previewContentW)
            {
                int safeTopW = Math.Max(S(240), topContentW);
                if (safeTopW != lastTopWrapW)
                {
                    lastTopWrapW = safeTopW;
                    st.TopPanel.SuspendLayout();
                    st.ReasonContent.SuspendLayout();
                    st.MetaPanel.SuspendLayout();
                    st.LblHeader.MaximumSize = new Size(safeTopW, 0);
                    st.LblAttr.MaximumSize = new Size(safeTopW, 0);

                    int reasonWrapW = Math.Max(S(200), safeTopW - S(4) - st.ReasonContent.Padding.Horizontal - S(4));
                    st.LblReasonCaption.MaximumSize = new Size(reasonWrapW, 0);
                    st.LblReason.MaximumSize = new Size(reasonWrapW, 0);

                    int metaValW = Math.Max(S(200), safeTopW - st.MetaKeyColW - S(16));
                    foreach (Label vl in st.MetaValLabels) vl.MaximumSize = new Size(metaValW, 0);
                    bool perform = st.Form.IsHandleCreated;
                    st.MetaPanel.ResumeLayout(perform);
                    st.ReasonContent.ResumeLayout(perform);
                    st.TopPanel.ResumeLayout(perform);
                }

                if (previewContentW > 0)
                {
                    int safePrevW = Math.Max(S(240), previewContentW - st.LblPreviewHdr.Margin.Horizontal);
                    if (safePrevW != lastPreviewWrapW)
                    {
                        lastPreviewWrapW = safePrevW;
                        st.LblPreviewHdr.MaximumSize = new Size(safePrevW, 0);
                    }
                }
            };

            // Height of everything below the top block at a given content width (preview at its minimum height).
            Func<int, int> reservedBottomH = delegate(int w)
            {
                Size probe = new Size(w, 0);
                return st.Root.Padding.Vertical
                    + st.LblPreviewHdr.GetPreferredSize(probe).Height + st.LblPreviewHdr.Margin.Vertical
                    + S(140) + st.PreviewWrapper.Padding.Vertical + st.PreviewWrapper.Margin.Vertical
                    + st.StatusPanel.GetPreferredSize(probe).Height + st.StatusPanel.Margin.Vertical
                    + st.BtnPanel.GetPreferredSize(probe).Height + st.BtnPanel.Margin.Vertical;
            };

            bool updatingLayout = false;
            Action updateLayout = delegate()
            {
                if (updatingLayout || st.Form.IsDisposed || st.Form.WindowState == FormWindowState.Minimized) return;
                updatingLayout = true;
                try
                {
                    int cw = (st.Form.ClientSize.Width > 0) ? st.Form.ClientSize.Width : S(780);
                    int ch = (st.Form.ClientSize.Height > 0) ? st.Form.ClientSize.Height : S(680);
                    int availW = Math.Max(S(240), cw - st.Root.Padding.Horizontal);
                    applyWrapWidths(availW, availW);

                    int maxTopH = Math.Max(S(120), ch - reservedBottomH(availW));
                    if (st.TopPanel.GetPreferredSize(new Size(availW, 0)).Height > maxTopH)
                    {
                        applyWrapWidths(Math.Max(S(240), availW - SystemInformation.VerticalScrollBarWidth), availW);
                        st.TopScrollHost.AutoScroll = true;
                        st.TopScrollHost.MaximumSize = new Size(0, maxTopH);
                    }
                    else
                    {
                        st.TopScrollHost.AutoScroll = false;
                        st.TopScrollHost.MaximumSize = new Size(0, 0);
                    }
                }
                finally
                {
                    updatingLayout = false;
                }
            };

            // Initial size: content-driven height, then one updateLayout pass (wrap widths + scroll clamp).
            int initClientW = S(780);
            int initAvailW = Math.Max(S(240), initClientW - st.Root.Padding.Horizontal);
            applyWrapWidths(initAvailW, initAvailW);
            int initTopH = st.TopPanel.GetPreferredSize(new Size(initAvailW, 0)).Height;
            int maxClientH = Math.Max(S(560), (int)(Screen.PrimaryScreen.WorkingArea.Height * 0.85));
            st.Form.ClientSize = new Size(initClientW, Math.Min(maxClientH, Math.Max(S(680), initTopH + reservedBottomH(initAvailW) + S(60))));
            updateLayout();

            st.BtnPanel.ResumeLayout(false);
            st.StatusPanel.ResumeLayout(false);
            st.MetaPanel.ResumeLayout(false);
            st.ReasonContent.ResumeLayout(false);
            st.ReasonBanner.ResumeLayout(false);
            st.TopPanel.ResumeLayout(false);
            st.TopScrollHost.ResumeLayout(false);
            st.Root.ResumeLayout(false);
            st.Form.ResumeLayout(false);

            st.Form.SizeChanged += (s, e) =>
            {
                if (updatingLayout || st.Form.IsDisposed || st.Form.WindowState == FormWindowState.Minimized) return;
                if (st.Form.ClientSize.Width <= 0 || st.Form.ClientSize.Height <= 0) return;
                st.Root.SuspendLayout();
                st.TopScrollHost.SuspendLayout();
                updateLayout();
                st.TopScrollHost.ResumeLayout(true);
                st.Root.ResumeLayout(true);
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

            int timeoutSec = req.Click1TimeoutSeconds;
            int lastRenderedSec = timeoutSec;
            long click1DeadlineMs = 0;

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
                            st.LblCountdown.Text = "Auto-cancels in 00:00";
                        }
                        if (Interlocked.CompareExchange(ref _decisionState, DECISION_TIMEOUT, DECISION_NONE) == DECISION_NONE)
                        {
                            EmitClick1Decision(req.RequestId, "timeout");
                            _allowClick1Close = true;
                            st.Form.Close();
                        }
                        return;
                    }
                    int remSec = (int)Math.Ceiling(remMs / 1000.0);
                    if (remSec != lastRenderedSec)
                    {
                        lastRenderedSec = remSec;
                        st.LblCountdown.Text = FormatCountdown(remSec);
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
                    st.Form.Close();
                }
            };

            st.Form.Shown += (s, e) =>
            {
                if (IsAborted())
                {
                    _allowClick1Close = true;
                    try { st.Form.Close(); } catch { }
                    return;
                }

                BringToFront(st.Form);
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

            st.Form.FormClosing += (s, e) =>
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
                if (current == DECISION_PROCEED && Volatile.Read(ref _uacCompleted) == 0)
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
            st.Form.FormClosed += (s, e) => disposeTimers();
            st.Form.Disposed += (s, e) => disposeTimers();
        }

        /// <summary>Click-1 approval form. <paramref name="theme"/> null = system theme; <paramref name="dpiScale"/> 0 = system DPI.</summary>
        public Form BuildClick1Form(BrokerRequestData req, DialogTheme theme = null, float dpiScale = 0F)
        {
            DialogTheme t = theme ?? DialogTheme.ResolveSystem();
            float scale = (dpiScale > 0F) ? dpiScale : GetSystemDpiScale();
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };

            _allowClick1Close = false;
            _countdownTimer = null;

            Padding none = new Padding(0);
            Form form = WinFormsThemeChrome.NewThemedForm("Click1Form", "Elevation Request — Google Antigravity", t);
            form.MinimumSize = new Size(S(680), S(560));

            TableLayoutPanel root = WinFormsThemeChrome.NewAutoTable("root", DockStyle.Fill, null, none, "*", "a a * a a");
            root.Padding = new Padding(S(14));

            Click1LayoutState state = new Click1LayoutState();
            state.Form = form;
            state.Root = root;

            BuildClick1TopPanel(req, t, scale, state);
            BuildClick1PreviewPanel(req, t, scale, state);
            BuildClick1StatusBar(req, t, scale, state);
            BuildClick1ButtonPanel(t, scale, state);

            root.Controls.Add(state.TopScrollHost, 0, 0);
            root.Controls.Add(state.LblPreviewHdr, 0, 1);
            root.Controls.Add(state.PreviewWrapper, 0, 2);
            root.Controls.Add(state.StatusPanel, 0, 3);
            root.Controls.Add(state.BtnPanel, 0, 4);

            form.Controls.Add(root);
            form.AcceptButton = null;
            form.CancelButton = _denyButton;

            WireClick1FormLifecycle(req, scale, state);
            return form;
        }
    }
}
