using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace AgentElevation
{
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

    internal static class WinFormsThemeChrome
    {
        internal static class Fonts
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

        internal static int ScalePx(int px, float dpiScale)
        {
            if (px <= 0) return 0;
            return (int)Math.Ceiling(px * (dpiScale < 1.0F ? 1.0F : dpiScale));
        }

        internal static void ApplyDarkTitleBar(Form form, DialogTheme theme)
        {
            if (!theme.IsDark) return;
            form.HandleCreated += (s, e) =>
            {
                try
                {
                    if (form.IsDisposed) return;
                    int useDark = 1;
                    if (NativeMethods.DwmSetWindowAttribute(form.Handle, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int)) != 0)
                    {
                        NativeMethods.DwmSetWindowAttribute(form.Handle, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
                    }
                }
                catch { }
            };
        }

        internal static void ApplyDarkControlScrollbars(Control ctrl, DialogTheme theme)
        {
            if (!theme.IsDark) return;
            ctrl.HandleCreated += (s, e) =>
            {
                try
                {
                    if (!ctrl.IsDisposed) NativeMethods.SetWindowTheme(ctrl.Handle, "DarkMode_Explorer", null);
                }
                catch { }
            };
        }

        internal static void ApplyThemedButton(Button btn, DialogTheme theme)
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

        internal static Form NewThemedForm(string name, string title, DialogTheme theme)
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
        internal static Label NewLabel(string name, string text, Color fore, Padding margin, Font font, int maxWidth)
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

        internal static Button NewButton(string name, string text, Size minSize, Padding padding, DialogTheme theme)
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

        internal static void ParseTrackSpec(string spec, Action<SizeType, float> add)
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
        internal static TableLayoutPanel NewAutoTable(string name, DockStyle dock, AutoSizeMode? autoSize, Padding margin, string cols, string rows)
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
    }
}
