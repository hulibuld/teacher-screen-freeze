using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace NcreShield
{
    sealed class MainForm : Form
    {
        readonly ShieldConfig _cfg;
        readonly PacketCore _core;
        readonly Engine _engine;
        MediaSource _media;

        Button _btnToggle;
        Label _lblState, _lblSource, _lblStat, _lblMode;
        PictureBox _preview;
        NotifyIcon _tray;
        System.Windows.Forms.Timer _ui;
        bool _busy;

        enum RunMode { None, Driver, Firewall }
        RunMode _mode = RunMode.None;

        public MainForm(bool startMinimized)
        {
            _cfg = ConfigIO.Load();
            if (string.IsNullOrEmpty(_cfg.MediaDir)) _cfg.MediaDir = "画面";
            _core = new PacketCore(_cfg);
            _engine = new Engine(_cfg, _core);

            BuildUi();
            LoadMedia();
            if (startMinimized) Hide();
            if (_cfg.Enabled) StartShield();
            else RefreshStatus();
        }

        void BuildUi()
        {
            Text = "教师端画面定格";
            ClientSize = new Size(580, 520);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9f);
            BackColor = Color.FromArgb(250, 250, 252);

            _btnToggle = new Button
            {
                Text = "启动",
                Location = new Point(24, 20),
                Size = new Size(150, 48),
                Font = new Font("Microsoft YaHei UI", 12f, FontStyle.Bold),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(0, 122, 204),
                ForeColor = Color.White
            };
            _btnToggle.FlatAppearance.BorderSize = 0;
            _btnToggle.Click += (s, e) => Toggle();
            Controls.Add(_btnToggle);

            _lblState = new Label
            {
                Text = "未启动",
                Location = new Point(190, 26),
                Size = new Size(360, 26),
                Font = new Font("Microsoft YaHei UI", 11f),
                ForeColor = Color.FromArgb(120, 120, 120)
            };
            Controls.Add(_lblState);

            _lblMode = new Label
            {
                Text = "",
                Location = new Point(190, 50),
                Size = new Size(360, 20),
                ForeColor = Color.FromArgb(130, 130, 130)
            };
            Controls.Add(_lblMode);

            var box = new GroupBox
            {
                Text = "教师端看到的画面",
                Location = new Point(24, 84),
                Size = new Size(532, 258)
            };
            Controls.Add(box);

            _preview = new PictureBox
            {
                Location = new Point(14, 22),
                Size = new Size(504, 186),
                SizeMode = PictureBoxSizeMode.Zoom,
                BackColor = Color.FromArgb(30, 30, 32)
            };
            box.Controls.Add(_preview);

            var btnFolder = new Button { Text = "选文件夹（图片轮播）", Location = new Point(14, 214), Size = new Size(178, 32) };
            btnFolder.Click += (s, e) => PickFolder();
            box.Controls.Add(btnFolder);

            var btnVideo = new Button { Text = "选视频（循环播放）", Location = new Point(200, 214), Size = new Size(160, 32) };
            btnVideo.Click += (s, e) => PickVideo();
            box.Controls.Add(btnVideo);

            var btnOpen = new Button { Text = "打开画面文件夹", Location = new Point(368, 214), Size = new Size(150, 32) };
            btnOpen.Click += (s, e) => OpenMediaDir();
            box.Controls.Add(btnOpen);

            _lblSource = new Label
            {
                Text = "",
                Location = new Point(24, 350),
                Size = new Size(532, 20),
                ForeColor = Color.FromArgb(90, 90, 90)
            };
            Controls.Add(_lblSource);

            _lblStat = new Label
            {
                Text = "",
                Location = new Point(24, 374),
                Size = new Size(532, 60),
                ForeColor = Color.FromArgb(110, 110, 110)
            };
            Controls.Add(_lblStat);

            var linkLog = new LinkLabel { Text = "运行日志", Location = new Point(24, 442), Size = new Size(80, 22) };
            linkLog.LinkClicked += (s, e) => OpenLog();
            Controls.Add(linkLog);

            var linkClean = new LinkLabel { Text = "清除所有改动", Location = new Point(110, 442), Size = new Size(110, 22) };
            linkClean.LinkClicked += (s, e) => CleanAll();
            Controls.Add(linkClean);

            var tip = new Label
            {
                Text = "教师端学生列表里始终显示本机在线，不出现任何异常提示。",
                Location = new Point(230, 444),
                Size = new Size(326, 20),
                ForeColor = Color.FromArgb(140, 140, 140)
            };
            Controls.Add(tip);

            var menu = new ContextMenuStrip();
            menu.Items.Add("显示窗口", null, (s, e) => { Show(); WindowState = FormWindowState.Normal; Activate(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("退出", null, (s, e) => { Shutdown(); });

            _tray = new NotifyIcon
            {
                Icon = SystemIcons.Shield,
                Text = "教师端画面定格",
                Visible = true,
                ContextMenuStrip = menu
            };
            _tray.DoubleClick += (s, e) => { Show(); WindowState = FormWindowState.Normal; Activate(); };

            _ui = new System.Windows.Forms.Timer { Interval = 1000 };
            _ui.Tick += (s, e) => RefreshStatus();
            _ui.Start();
        }

        // ---------- 启停 ----------

        void Toggle()
        {
            if (_busy) return;
            _busy = true;
            try
            {
                if (_mode == RunMode.None) { StartShield(); _cfg.Enabled = true; }
                else { StopShield(); _cfg.Enabled = false; }
                ConfigIO.Save(_cfg);
            }
            finally { _busy = false; }
            RefreshStatus();
        }

        void StartShield()
        {
            // 模式 2：用户明确只要防火墙
            if (_cfg.Mode == 2) { StartFirewall(); return; }

            try
            {
                _engine.Start();
                _mode = RunMode.Driver;
                Log.Ok("驱动模式已启动");
                return;
            }
            catch (Exception ex)
            {
                Log.Warn("驱动模式不可用：" + ex.Message);
                if (_cfg.Mode == 1)
                {
                    MessageBox.Show(ex.Message, "教师端画面定格", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    _mode = RunMode.None;
                    return;
                }
            }

            // 驱动起不来 → 退到防火墙
            StartFirewall();
        }

        void StartFirewall()
        {
            _mode = RunMode.Firewall;
            _lblState.Text = "正在启动…";
            _lblState.ForeColor = Color.FromArgb(180, 120, 0);
            _lblMode.Text = "正在配置防火墙规则，最多十几秒";
            SetBusy(true);

            var worker = new System.ComponentModel.BackgroundWorker();
            worker.DoWork += (bs, be) =>
            {
                var progs = FirewallMode.DetectPrograms();
                if (progs.Count == 0) Log.Warn("没找到威讯课堂软件，改为按端口拦截");
                be.Result = FirewallMode.Apply(_cfg, progs, x => Log.Warn(x));
            };
            worker.RunWorkerCompleted += (bs, be) =>
            {
                SetBusy(false);
                bool ok = be.Error == null && be.Result is bool && (bool)be.Result;
                if (ok)
                {
                    _mode = RunMode.Firewall;
                    Log.Ok("防火墙模式已启动");
                }
                else
                {
                    _mode = RunMode.None;
                    var msg = be.Error != null ? be.Error.Message : "规则没能写进系统防火墙。";
                    Log.Warn("防火墙模式启动失败：" + msg);
                    MessageBox.Show("启动失败：" + msg, "教师端画面定格",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                RefreshStatus();
            };
            worker.RunWorkerAsync();
        }

        void SetBusy(bool busy)
        {
            _busy = busy;
            if (_btnToggle != null) _btnToggle.Enabled = !busy;
        }

        void StopShield()
        {
            if (_mode == RunMode.Driver) { try { _engine.Stop(); } catch { } }
            else if (_mode == RunMode.Firewall)
            {
                SetBusy(true);
                _lblState.Text = "正在停止…";
                var w = new System.ComponentModel.BackgroundWorker();
                w.DoWork += (a, b) => FirewallMode.Remove(x => Log.Warn(x));
                w.RunWorkerCompleted += (a, b) => { SetBusy(false); RefreshStatus(); };
                w.RunWorkerAsync();
                _mode = RunMode.None;
                Log.Info("已停止（规则清理中）");
                return;
            }
            _mode = RunMode.None;
            Log.Info("已停止");
        }

        void CleanAll()
        {
            if (MessageBox.Show("把程序对系统做的所有改动全部撤掉？\r\n（防火墙规则会删除，程序也会停止）",
                    "教师端画面定格", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            StopShield();
            _cfg.Enabled = false;
            ConfigIO.Save(_cfg);
            MessageBox.Show("已清除。", "教师端画面定格", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RefreshStatus();
        }

        void Shutdown()
        {
            StopShield();
            if (_tray != null) _tray.Visible = false;
            Application.Exit();
        }

        // ---------- 素材 ----------

        void LoadMedia()
        {
            var dir = MediaDirFull;
            Directory.CreateDirectory(dir);

            // 优先用配置里指定的视频
            if (!string.IsNullOrEmpty(_cfg.VideoFile))
            {
                var vp = Path.Combine(dir, _cfg.VideoFile);
                if (File.Exists(vp) && TrySetVideo(vp, false)) return;
            }

            // 其次「录制.mp4」
            var dflt = Path.Combine(dir, "录制.mp4");
            if (File.Exists(dflt) && TrySetVideo(dflt, false)) return;

            var seq = new ImageSequence(dir, _cfg.SecondsPerImage);
            if (seq.Count > 0) { SetMedia(seq); return; }

            SetMedia(new PlaceholderSource());
            _lblMode.Text = "把截图放进「画面」文件夹，或放一个叫「录制.mp4」的视频。";
        }

        bool TrySetVideo(string path, bool complain)
        {
            try
            {
                var vs = new VideoSource(path);
                if (!vs.Ready)
                {
                    vs.Dispose();
                    if (complain) MessageBox.Show("这个视频打不开，换一个 MP4（H.264）试试。",
                        "教师端画面定格", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return false;
                }
                SetMedia(vs);
                return true;
            }
            catch (Exception ex)
            {
                Log.Warn("视频加载失败：" + ex.Message);
                if (complain) MessageBox.Show("视频加载失败：" + ex.Message,
                    "教师端画面定格", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
        }

        void SetMedia(MediaSource m)
        {
            var old = _media;
            _media = m;
            _engine.SetMedia(m);
            if (old != null) { try { old.Dispose(); } catch { } }
            _lblSource.Text = "当前素材：" + m.Describe();
            RefreshPreview();
        }

        void RefreshPreview()
        {
            try
            {
                using (var bmp = _media.Frame(320, 240, DateTime.Now))
                {
                    if (bmp == null) return;
                    var old = _preview.Image;
                    _preview.Image = (Bitmap)bmp.Clone();
                    if (old != null) old.Dispose();
                }
            }
            catch { }
        }

        void PickFolder()
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选一个放截图的文件夹";
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                var dir = dlg.SelectedPath;
                var mp4 = Path.Combine(dir, "录制.mp4");
                if (File.Exists(mp4)) { _cfg.MediaDir = dir; _cfg.VideoFile = "录制.mp4"; ConfigIO.Save(_cfg); TrySetVideo(mp4, true); return; }

                var seq = new ImageSequence(dir, _cfg.SecondsPerImage);
                if (seq.Count == 0)
                {
                    MessageBox.Show("这个文件夹里没有图片（jpg/png/bmp）。", "教师端画面定格",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                _cfg.MediaDir = dir;
                _cfg.VideoFile = "";
                ConfigIO.Save(_cfg);
                SetMedia(seq);
            }
        }

        void PickVideo()
        {
            using (var dlg = new OpenFileDialog())
            {
                dlg.Filter = "视频文件|*.mp4;*.wmv;*.avi;*.mov;*.mkv|所有文件|*.*";
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                if (!TrySetVideo(dlg.FileName, true)) return;
                _cfg.MediaDir = Path.GetDirectoryName(dlg.FileName);
                _cfg.VideoFile = Path.GetFileName(dlg.FileName);
                ConfigIO.Save(_cfg);
                _lblMode.Text = "视频从别处读取，建议拷进「画面」文件夹以免被删。";
            }
        }

        string MediaDirFull
        {
            get
            {
                var d = _cfg.MediaDir;
                return Path.IsPathRooted(d) ? d : Path.Combine(Program.BaseDir, d);
            }
        }

        void OpenMediaDir()
        {
            try { Directory.CreateDirectory(MediaDirFull); Process.Start("explorer.exe", "\"" + MediaDirFull + "\""); }
            catch (Exception ex) { MessageBox.Show(ex.Message); }
        }

        void OpenLog()
        {
            var p = Path.Combine(Program.BaseDir, "日志", "运行日志.txt");
            try { if (File.Exists(p)) Process.Start("notepad.exe", "\"" + p + "\""); else MessageBox.Show("还没有日志。"); }
            catch (Exception ex) { MessageBox.Show(ex.Message); }
        }

        // ---------- 状态刷新 ----------

        void RefreshStatus()
        {
            switch (_mode)
            {
                case RunMode.Driver:
                    _btnToggle.Text = "停止";
                    _btnToggle.BackColor = Color.FromArgb(196, 43, 28);
                    _lblState.Text = "运行中 · 教师端画面已替换";
                    _lblState.ForeColor = Color.FromArgb(16, 137, 62);
                    _lblMode.Text = "模式：驱动改写（可自定义画面）";
                    _lblStat.Text = string.Format(
                        "心跳 {0} · 画面帧 {1} · 分片 {2}\r\n拦投屏通知 {3} · 拦命令 {4} · 拦广播 {5}",
                        _core.StatHeartbeat, _core.StatFramesBuilt, _core.StatLantRewritten,
                        _core.StatRemoteViewBlocked, _core.StatCommandBlocked, _core.StatInboundDropped);
                    if (_tray != null) _tray.Text = "教师端画面定格 · 运行中";
                    break;

                case RunMode.Firewall:
                    _btnToggle.Text = "停止";
                    _btnToggle.BackColor = Color.FromArgb(196, 43, 28);
                    _lblState.Text = "运行中 · 教师端画面已冻结";
                    _lblState.ForeColor = Color.FromArgb(16, 137, 62);
                    _lblMode.Text = "模式：防火墙拦截（画面停在最后一帧）";
                    _lblStat.Text = "教师端不再收到本机画面，也不再能下发广播与控制。\r\n心跳保持，教师端显示在线。";
                    if (_tray != null) _tray.Text = "教师端画面定格 · 运行中（防火墙）";
                    break;

                default:
                    _btnToggle.Text = "启动";
                    _btnToggle.BackColor = Color.FromArgb(0, 122, 204);
                    _lblState.Text = "未启动";
                    _lblState.ForeColor = Color.FromArgb(120, 120, 120);
                    if (_lblMode.Text.StartsWith("模式")) _lblMode.Text = "";
                    _lblStat.Text = string.IsNullOrEmpty(_core.LastError) ? "" : ("上次错误：" + _core.LastError);
                    if (_tray != null) _tray.Text = "教师端画面定格 · 未启动";
                    break;
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (WindowState == FormWindowState.Minimized) Hide();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); return; }
            StopShield();
            if (_tray != null) _tray.Visible = false;
            base.OnFormClosing(e);
        }
    }
}
