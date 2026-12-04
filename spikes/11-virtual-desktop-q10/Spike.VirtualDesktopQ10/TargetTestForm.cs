using System.Drawing;
using System.Windows.Forms;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// V1-V4 无害内置目标测试窗体：
/// 上半区包含标准 WinForms 控件（文本框、按钮、状态标签）；
/// 下半区包含纯自绘 Canvas 面板（无子控件，用于对比 UIA 覆盖率与画面抓图还原度）。
/// </summary>
internal sealed class TargetTestForm : Form
{
    private readonly TextBox _inputBox;
    private readonly Button _actionButton;
    private readonly Label _statusLabel;
    private readonly CustomCanvasPanel _customCanvas;
    private readonly string? _readyFilePath;
    private int _invokeCount;

    public TargetTestForm(string? readyFilePath)
    {
        _readyFilePath = readyFilePath;

        Text = "Xiansi VD-0 Q10 Target Window";
        Name = "XiansiTargetForm";
        AccessibleName = "XiansiTargetForm";
        StartPosition = FormStartPosition.Manual;
        Location = new Point(80, 80);
        ClientSize = new Size(640, 420);
        BackColor = Color.FromArgb(245, 247, 250);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = false;

        var header = new Label
        {
            Name = "HeaderLabel",
            AccessibleName = "XiansiHeaderLabel",
            Text = "VD-0 Hidden Desktop Test Surface (Standard Controls + Custom Canvas)",
            Location = new Point(20, 16),
            Size = new Size(600, 26),
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(20, 35, 60),
        };

        _inputBox = new TextBox
        {
            Name = "InputBox",
            AccessibleName = "XiansiInputBox",
            Location = new Point(20, 56),
            Size = new Size(380, 30),
            Font = new Font("Segoe UI", 11f),
            Text = string.Empty,
        };

        _actionButton = new Button
        {
            Name = "ActionButton",
            AccessibleName = "XiansiActionButton",
            Text = "Apply Input",
            Location = new Point(416, 54),
            Size = new Size(196, 34),
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            BackColor = Color.FromArgb(30, 102, 245),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
        };
        _actionButton.Click += OnActionButtonClicked;

        // 不设置 AccessibleName，以便 UIA Current.Name 直接暴露动态 Label.Text 供回读核验
        _statusLabel = new Label
        {
            Name = "StatusLabel",
            Text = "STATUS:READY",
            Location = new Point(20, 104),
            Size = new Size(592, 34),
            Font = new Font("Consolas", 12f, FontStyle.Bold),
            BackColor = Color.FromArgb(228, 238, 252),
            ForeColor = Color.FromArgb(15, 60, 130),
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 0, 8, 0),
        };

        _customCanvas = new CustomCanvasPanel
        {
            Name = "CustomCanvas",
            AccessibleName = "XiansiCustomCanvas",
            Location = new Point(20, 156),
            Size = new Size(592, 240),
        };

        Controls.Add(header);
        Controls.Add(_inputBox);
        Controls.Add(_actionButton);
        Controls.Add(_statusLabel);
        Controls.Add(_customCanvas);

        Shown += OnFormShown;
    }

    private void OnActionButtonClicked(object? sender, EventArgs e)
    {
        _invokeCount++;
        var updated = $"APPLIED:{_inputBox.Text}";
        _statusLabel.Text = updated;
        _statusLabel.BackColor = Color.FromArgb(212, 244, 224);
        _statusLabel.ForeColor = Color.FromArgb(14, 98, 48);
        _customCanvas.UpdateBanner($"{updated} (#{_invokeCount})");
    }

    private void OnFormShown(object? sender, EventArgs e)
    {
        Refresh();
        if (!string.IsNullOrWhiteSpace(_readyFilePath))
        {
            var dir = Path.GetDirectoryName(_readyFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var content = $"{Environment.ProcessId}|{Handle.ToInt64()}";
            File.WriteAllText(_readyFilePath, content);
        }
    }

    private sealed class CustomCanvasPanel : Panel
    {
        private string _banner = "CANVAS:IDLE";

        public CustomCanvasPanel()
        {
            DoubleBuffered = true;
            BackColor = Color.FromArgb(24, 30, 44);
        }

        public void UpdateBanner(string banner)
        {
            _banner = banner;
            Invalidate();
            Update();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.Clear(Color.FromArgb(24, 30, 44));

            // 绘制多个视觉伪控件（无真实子 HWND / 无 UIA 节点）
            using var accentBrush = new SolidBrush(Color.FromArgb(234, 88, 12));
            using var tealBrush = new SolidBrush(Color.FromArgb(13, 148, 136));
            using var cardBrush = new SolidBrush(Color.FromArgb(39, 50, 74));
            using var borderPen = new Pen(Color.FromArgb(96, 165, 250), 2f);
            using var whiteBrush = new SolidBrush(Color.White);
            using var titleFont = new Font("Segoe UI", 11f, FontStyle.Bold);
            using var subFont = new Font("Consolas", 10f, FontStyle.Regular);

            g.FillRectangle(cardBrush, 16, 16, Width - 32, 84);
            g.DrawRectangle(borderPen, 16, 16, Width - 32, 84);
            g.DrawString("Owner-Drawn Custom Canvas (No Child Controls)", titleFont, whiteBrush, 28, 28);
            g.DrawString(_banner, subFont, whiteBrush, 28, 60);

            g.FillRectangle(accentBrush, 16, 120, 180, 56);
            g.DrawString("Fake Canvas Button A", titleFont, whiteBrush, 28, 138);

            g.FillRectangle(tealBrush, 214, 120, 180, 56);
            g.DrawString("Fake Canvas Button B", titleFont, whiteBrush, 226, 138);

            g.FillEllipse(accentBrush, 430, 118, 60, 60);
            g.FillEllipse(tealBrush, 504, 118, 60, 60);
        }
    }
}
