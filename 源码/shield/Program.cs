using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace NcreShield
{
    static class Program
    {
        public static readonly string BaseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');

        [STAThread]
        static void Main(string[] args)
        {
            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                try
                {
                    var ex = e.ExceptionObject as Exception;
                    Log.Init(Path.Combine(BaseDir, "日志"));
                    Log.Warn("未捕获异常：" + (ex == null ? "未知" : ex.ToString()));
                }
                catch { }
            };
            Application.ThreadException += (s, e) =>
            {
                try
                {
                    Log.Init(Path.Combine(BaseDir, "日志"));
                    Log.Warn("界面线程异常：" + e.Exception);
                }
                catch { }
            };
            try
            {
                Run(args);
            }
            catch (Exception ex)
            {
                try
                {
                    Log.Init(Path.Combine(BaseDir, "日志"));
                    Log.Warn("启动失败：" + ex);
                }
                catch { }
                MessageBox.Show("启动失败：" + ex.Message, "教师端画面定格",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        static void Run(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (!IsAdmin())
            {
                // 已经是"被提权拉起"的一次，还拿不到管理员，就别再循环了
                bool retried = args.Length > 0 && Array.IndexOf(args, "--elevated") >= 0;
                if (!retried && RelaunchAsAdmin())
                {
                    return;
                }
                MessageBox.Show("需要管理员权限才能接管课堂软件的收发数据。\r\n" +
                                "请在弹出询问时点「是」；如果没有弹窗，请右键本程序 → 以管理员身份运行。",
                    "教师端画面定格", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // 单实例
            bool created;
            using (var mutex = new Mutex(true, @"Global\NcreShield_SingleInstance", out created))
            {
                if (!created)
                {
                    MessageBox.Show("程序已经在运行了（看右下角托盘图标）。", "教师端画面定格",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                Log.Init(Path.Combine(BaseDir, "日志"));
                Log.Ok("=== 启动 " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " ===");

                bool startMin = args.Length > 0 && args[0].Contains("min");
                Application.Run(new MainForm(startMin));
            }
        }

        public static bool IsAdmin()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        static bool RelaunchAsAdmin()
        {
            try
            {
                var exe = Application.ExecutablePath;
                var psi = new ProcessStartInfo(exe, "--elevated") { UseShellExecute = true, Verb = "runas" };
                Process.Start(psi);
                return true;
            }
            catch { return false; }
        }
    }
}
