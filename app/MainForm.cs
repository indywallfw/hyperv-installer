// The installer's window: one page of choices, then download, check and
// install. The install itself runs in a PowerShell window next to it, which
// says what to do in the VM's console.
using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Indywall Setup")]
[assembly: AssemblyDescription("Installs the Indywall firewall in a Hyper-V virtual machine")]
[assembly: AssemblyProduct("Indywall")]
[assembly: AssemblyCompany("Indywall")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Indywall")]

namespace Indywall.Setup
{
    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool first;
            // two at once would write the same download
            using (new Mutex(true, @"Global\IndywallSetup", out first))
            {
                if (!first)
                {
                    MessageBox.Show("The Indywall installer is already open.", "Indywall Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Application.Run(new MainForm(Workspace.Default(),
                    new ImageSource(ImageSource.DefaultUrl, Workspace.Resource("signing-key.pub"))));
            }
        }
    }

    public class MainForm : Form
    {
        readonly Workspace workspace;
        readonly ImageSource source;

        readonly TextBox vmName = new TextBox();
        readonly ComboBox adapter = new ComboBox();
        readonly TextBox lanAddress = new TextBox();
        readonly NumericUpDown cpu = new NumericUpDown();
        readonly ComboBox memory = new ComboBox();
        readonly NumericUpDown disk = new NumericUpDown();
        readonly TextBox vmPath = new TextBox();
        readonly Button browse = new Button();
        readonly TableLayoutPanel fields = new TableLayoutPanel();
        readonly Label subtitle = new Label();
        readonly Label status = new Label();
        readonly ProgressBar progress = new ProgressBar();
        readonly Button action = new Button();
        readonly Button close = new Button();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();

        static readonly int[] MemoryChoices = { 0, 4, 6, 8, 12, 16, 24, 32 };

        enum Step { Loading, NoHyperV, Ready, Downloading, Installing, Done, Failed }

        Step step;
        ComputerInfo computer;
        CancellationTokenSource cancel;
        Process install;
        string result;
        long shown;         // when the progress was last drawn (ticks)

        public MainForm(Workspace workspace, ImageSource source)
        {
            this.workspace = workspace;
            this.source = source;
            BuildWindow();
            timer.Interval = 1000;
            timer.Tick += delegate { CheckInstall(); };
            Load += delegate { LoadComputer(); };
            FormClosing += OnClosing;
        }

        // -- the window ------------------------------------------------------------

        void BuildWindow()
        {
            SuspendLayout();
            Font = new Font("Segoe UI", 9f);
            AutoScaleDimensions = new SizeF(96f, 96f);
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = "Indywall Setup";
            ClientSize = new Size(580, 500);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = SystemColors.Window;
            Icon icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            Icon = icon;

            var picture = new PictureBox();
            picture.Image = icon.ToBitmap();
            picture.SizeMode = PictureBoxSizeMode.Zoom;
            picture.SetBounds(24, 22, 40, 40);
            var title = new Label();
            title.Text = "Install Indywall";
            title.Font = new Font("Segoe UI Semibold", 15f);
            title.SetBounds(74, 16, 480, 30);
            subtitle.Text = "A firewall in a Hyper-V virtual machine on this computer";
            subtitle.ForeColor = SystemColors.GrayText;
            subtitle.SetBounds(76, 46, 480, 20);

            vmName.Text = "Indywall";
            vmName.MaxLength = 64;
            adapter.DropDownStyle = ComboBoxStyle.DropDownList;
            lanAddress.Text = "10.23.5.1";
            cpu.Minimum = 2; cpu.Maximum = 64; cpu.Value = 4;
            disk.Minimum = 32; disk.Maximum = 2048; disk.Value = 64;
            memory.DropDownStyle = ComboBoxStyle.DropDownList;
            foreach (int gb in MemoryChoices)
                memory.Items.Add(gb == 0 ? "Automatic (8 GB, or what is free)" : gb + " GB");
            memory.SelectedIndex = 0;
            browse.Text = "Browse...";
            browse.Click += delegate { Browse(); };

            fields.ColumnCount = 3;
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92));
            fields.SetBounds(24, 86, 532, 258);
            Row("VM name", vmName, null);
            Row("Internet connection", adapter, null);
            Row("Firewall's LAN address", lanAddress, null);
            Row("Processors", cpu, null);
            Row("Memory", memory, null);
            Row("Disk, up to (GB)", disk, null);
            Row("VM folder (optional)", vmPath, browse);
            cpu.Anchor = disk.Anchor = AnchorStyles.Left;
            cpu.Width = disk.Width = 80;

            status.SetBounds(24, 352, 532, 64);
            status.AutoEllipsis = true;
            progress.SetBounds(24, 420, 532, 14);
            action.SetBounds(336, 452, 120, 30);
            action.Click += delegate { OnAction(); };
            close.Text = "Close";
            close.SetBounds(466, 452, 90, 30);
            close.Click += delegate { Close(); };
            AcceptButton = action;

            Controls.AddRange(new Control[] { picture, title, subtitle, fields, status, progress, action, close });
            ResumeLayout(false);
            PerformLayout();
        }

        void Row(string text, Control control, Control extra)
        {
            int row = fields.RowStyles.Count;
            fields.RowCount = row + 1;
            fields.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            var label = new Label();
            label.Text = text;
            label.AutoSize = true;
            label.Anchor = AnchorStyles.Left;
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            control.AccessibleName = text;
            fields.Controls.Add(label, 0, row);
            fields.Controls.Add(control, 1, row);
            if (extra == null) { fields.SetColumnSpan(control, 2); return; }
            extra.Anchor = AnchorStyles.Right;
            extra.Size = new Size(84, 26);
            fields.Controls.Add(extra, 2, row);
        }

        void Show(Step next, string text)
        {
            step = next;
            status.Text = text;
            status.ForeColor = next == Step.Failed ? Color.Firebrick : SystemColors.WindowText;
            fields.Enabled = next == Step.Ready || next == Step.Failed && computer != null;
            progress.Visible = next == Step.Loading || next == Step.Downloading || next == Step.Installing;
            progress.Style = next == Step.Downloading ? ProgressBarStyle.Continuous : ProgressBarStyle.Marquee;
            action.Enabled = next != Step.Loading && next != Step.Installing;
            action.Text = next == Step.Downloading ? "Cancel" : next == Step.Done ? "Open web GUI" :
                next == Step.NoHyperV ? "Turn on Hyper-V" : next == Step.Failed ? "Try again" : "Install";
            if (action.Enabled) action.Select();
        }

        void Browse()
        {
            using (var dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Folder for the VM and its disk";
                if (vmPath.Text != "") dialog.SelectedPath = vmPath.Text;
                if (dialog.ShowDialog(this) == DialogResult.OK) vmPath.Text = dialog.SelectedPath;
            }
        }

        // -- the steps ---------------------------------------------------------------

        /// <summary>runs work on another thread and its result, or the error, back in the window</summary>
        void Background<T>(Func<T> work, Action<T> done)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                T value = default(T);
                Exception error = null;
                try { value = work(); }
                catch (Exception e) { error = e; }
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        if (error == null) done(value);
                        else if (error is OperationCanceledException)
                            Show(Step.Ready, "The download was stopped. Install continues it where it stopped.");
                        else Show(Step.Failed, error.Message);
                    });
                }
                catch (InvalidOperationException) { }   // the window is closed
            });
        }

        void LoadComputer()
        {
            Show(Step.Loading, "Looking at this computer's Hyper-V and network adapters...");
            Background<ComputerInfo>(delegate { workspace.Extract(); return workspace.ReadComputer(); }, ShowComputer);
        }

        void ShowComputer(ComputerInfo info)
        {
            if (info.HyperV == "missing")
            {
                Show(Step.NoHyperV, "Hyper-V is not turned on. It is part of Windows 10/11 Pro and Enterprise and of Windows Server. " +
                    "Turn it on here, restart Windows, then start this installer again.");
                return;
            }
            if (info.HyperV != "ready")
            {
                Show(Step.Failed, "The Hyper-V service (Hyper-V Virtual Machine Management) is not running. Start it, or restart Windows, then try again.");
                return;
            }
            computer = info;
            adapter.Items.Clear();
            foreach (AdapterInfo item in info.Adapters)
            {
                adapter.Items.Add(item);
                if (item.Preferred && adapter.SelectedIndex < 0) adapter.SelectedItem = item;
            }
            Show(Step.Ready, "The newest Indywall image is downloaded from the update server (about 2.8 GB), then the VM is created. " +
                "This computer's network connection can drop for a moment while its switch is set up.");
        }

        void OnAction()
        {
            switch (step)
            {
                case Step.NoHyperV: TurnOnHyperV(); break;
                case Step.Downloading: action.Enabled = false; cancel.Cancel(); break;
                case Step.Done: Process.Start(result); break;
                case Step.Failed:
                    if (computer == null) LoadComputer(); else StartDownload();
                    break;
                case Step.Ready: StartDownload(); break;
            }
        }

        void TurnOnHyperV()
        {
            try { workspace.Start("EnableHyperV", true).Dispose(); }
            catch (Exception e) { Show(Step.Failed, e.Message); return; }
            Show(Step.NoHyperV, "Hyper-V is being turned on in the window that opened. When it is done, restart Windows and start this installer again.");
            action.Enabled = false;
        }

        InstallOptions Options()
        {
            var options = new InstallOptions();
            options.VmName = vmName.Text.Trim();
            options.VmPath = vmPath.Text.Trim();
            options.Cpu = (int)cpu.Value;
            options.MemoryGB = MemoryChoices[memory.SelectedIndex];
            options.DiskGB = (int)disk.Value;
            options.Adapter = (AdapterInfo)adapter.SelectedItem;
            options.LanAddress = lanAddress.Text.Trim();
            return options;
        }

        void StartDownload()
        {
            InstallOptions options = Options();
            string problem = options.Problem(computer);
            if (problem != null) { Show(Step.Failed, problem); return; }
            Show(Step.Downloading, "Asking the update server for the newest image...");
            progress.Value = 0;
            cancel = new CancellationTokenSource();
            CancellationToken token = cancel.Token;
            Background<string>(delegate
            {
                ImageInfo image = source.Latest();
                token.ThrowIfCancellationRequested();
                return source.Download(image, workspace.Images, delegate(string what, long done, long total)
                {
                    long now = DateTime.UtcNow.Ticks;
                    if (done < total && now - Interlocked.Read(ref shown) < TimeSpan.TicksPerSecond / 5) return;
                    Interlocked.Exchange(ref shown, now);
                    try { BeginInvoke((Action)delegate { ShowProgress(image, what, done, total); }); }
                    catch (InvalidOperationException) { }
                }, token);
            }, delegate(string iso) { StartInstall(options, iso); });
        }

        void ShowProgress(ImageInfo image, string what, long done, long total)
        {
            if (step != Step.Downloading) return;
            progress.Value = (int)(done * 100 / total);
            status.Text = string.Format(CultureInfo.CurrentCulture, "{0} Indywall {1}: {2:0.00} of {3:0.00} GB",
                what, image.Version, done / 1e9, total / 1e9);
        }

        void StartInstall(InstallOptions options, string iso)
        {
            try { install = workspace.StartInstall(options, iso); }
            catch (Exception e) { Show(Step.Failed, e.Message); return; }
            Show(Step.Installing, "The installation runs in the PowerShell window that opened. When the VM's window appears, log in as " +
                "\"installer\" with the password \"indywall\", follow the steps and choose your root password there. " +
                "Keep both windows open until this one says that Indywall is running.");
            timer.Start();
        }

        void CheckInstall()
        {
            bool exited = install.HasExited;   // first: the result is written before it exits
            result = workspace.Result();
            if (result == null && !exited) return;
            timer.Stop();
            install.Dispose();
            if (result != null)
                Show(Step.Done, "Indywall is running at " + result + ". Log in as root with the password you set. " +
                    "Your browser warns about the certificate the first time, because the firewall made it itself.");
            else
                Show(Step.Failed, "The installation did not finish. The reason is in the newest file in " + workspace.Logs + ".");
        }

        void OnClosing(object sender, FormClosingEventArgs e)
        {
            if (step == Step.Downloading)
            {
                if (e.CloseReason == CloseReason.UserClosing && MessageBox.Show(this,
                    "Stop the download? It continues where it stopped the next time.", Text,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                cancel.Cancel();
            }
            timer.Stop();
        }
    }
}
