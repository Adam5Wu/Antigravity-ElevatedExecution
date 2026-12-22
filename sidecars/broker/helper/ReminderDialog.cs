using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace AgentElevation
{
    public sealed partial class BrokerEngine
    {
        /// <summary>Reminder form. <paramref name="theme"/> null = system theme; <paramref name="dpiScale"/> 0 = system DPI.</summary>
        public Form BuildReminderForm(string activeSummary, int queueCount, DialogTheme theme = null, float dpiScale = 0F)
        {
            DialogTheme t = theme ?? DialogTheme.ResolveSystem();
            float scale = (dpiScale > 0F) ? dpiScale : GetSystemDpiScale();
            Func<int, int> S = delegate(int px) { return WinFormsThemeChrome.ScalePx(px, scale); };

            Padding none = new Padding(0);
            Form form = WinFormsThemeChrome.NewThemedForm("ReminderForm", "Pending Elevation Queue — Google Antigravity", t);
            form.FormBorderStyle = FormBorderStyle.FixedDialog;
            form.MaximizeBox = false;

            int targetClientW = S(500);
            int wrapW = targetClientW - S(32);

            TableLayoutPanel root = WinFormsThemeChrome.NewAutoTable("root", DockStyle.Fill, null, none, "*", "* a");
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
            WinFormsThemeChrome.ApplyDarkControlScrollbars(scrollHost, t);

            TableLayoutPanel contentTable = WinFormsThemeChrome.NewAutoTable("contentTable", DockStyle.Top, AutoSizeMode.GrowAndShrink, none, "*", "a a a");
            contentTable.Padding = none;
            contentTable.Controls.Add(WinFormsThemeChrome.NewLabel("lblTitle",
                string.Format(CultureInfo.InvariantCulture, "Elevation Queue Reminder ({0} waiting)", queueCount),
                t.FormForeColor, new Padding(0, 0, 0, S(8)), WinFormsThemeChrome.Fonts.Bold11, wrapW), 0, 0);
            contentTable.Controls.Add(WinFormsThemeChrome.NewLabel("lblActive",
                "Active elevated task: " + (string.IsNullOrEmpty(activeSummary) ? "(running)" : activeSummary),
                t.FormForeColor, new Padding(0, 0, 0, S(8)), null, wrapW), 0, 1);
            contentTable.Controls.Add(WinFormsThemeChrome.NewLabel("lblHint",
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

            Button btnDismiss = WinFormsThemeChrome.NewButton("btnDismiss", "Dismiss", new Size(S(100), S(32)), new Padding(S(8), S(4), S(8), S(4)), t);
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
    }
}
