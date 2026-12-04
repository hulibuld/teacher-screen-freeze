using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace NcreShield
{
    sealed class ShieldConfig
    {
        public bool Enabled = true;
        public string TeacherIp = "";          // 空 = 自动探测（从心跳目的地址学习）
        public int HeartbeatPort = 4809;
        public int LantPort = 4705;
        public bool FreezeScreen = true;        // 用素材替换上传缩略图
        public bool KeepHeartbeat = true;       // 保持在线心跳
        public bool BlockInbound = true;        // 丢弃教师入站控制/广播
        public bool FakeConnections = true;     // 对教师端保持"连接正常"的假信号

        // 4806/TCP 连续投屏的总开关。教师端靠 5512/UDP 上一条 MESS feature=8 通知
        // 让本机启动桌面编码器。拦住它，4806 即使被连上也没有画面。
        public bool BlockRemoteView = true;

        // 会话通道端口（MESS 下发走这里）。频道 1 = 5512，公式 5000 + 频道*512。
        public int SessionPort = 5512;

        // 4806/TCP 本身要不要一并挡。默认关：只挡 feature=8 更干净，
        // 教师端连不上 TCP 反而可能弹提示。
        public bool BlockDesktopTcp = false;
        public int DesktopTcpPort = 4806;

        // 教师端下发的 COMD 命令事务（锁屏/关机/远程运行等）。
        public bool BlockCommand = true;

        // 尾字节是否保留原帧的（默认按位置填实测值）。真机上若画面异常，
        // 把这个改 true 可以排除尾字节这个变量。
        public bool PreserveTailByte = false;
        public string MediaDir = "画面";
        public string VideoFile = "";
        public int SecondsPerImage = 8;
        // 0=自动（先试驱动，失败退防火墙） 1=只用驱动 2=只用防火墙
        public int Mode = 0;
        public string[] BlockPorts = new string[] { };  // 追加屏蔽端口，如 "9997/udp"
        public string[] AllowIp = new string[] { };
    }

    static class ConfigIO
    {
        public static string BaseDir
        {
            get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); }
        }

        public static string ConfigPath { get { return Path.Combine(BaseDir, "配置.json"); } }

        public static ShieldConfig Load()
        {
            try
            {
                if (File.Exists(ConfigPath))
                {
                    var json = File.ReadAllText(ConfigPath, Encoding.UTF8);
                    var ser = new JavaScriptSerializer();
                    var c = ser.Deserialize<ShieldConfig>(json);
                    if (c != null) return c;
                }
            }
            catch (Exception ex)
            {
                Log.Warn("读配置失败，用默认值：" + ex.Message);
            }
            return new ShieldConfig();
        }

        public static void Save(ShieldConfig c)
        {
            try
            {
                var ser = new JavaScriptSerializer();
                File.WriteAllText(ConfigPath, ser.Serialize(c), new UTF8Encoding(false));
            }
            catch (Exception ex) { Log.Warn("写配置失败：" + ex.Message); }
        }
    }

    static class Log
    {
        static readonly object Gate = new object();
        static string _path;

        public static void Init(string dir)
        {
            try
            {
                Directory.CreateDirectory(dir);
                _path = Path.Combine(dir, "运行日志.txt");
                // 超过 2MB 就滚一份
                if (File.Exists(_path) && new FileInfo(_path).Length > 2 * 1024 * 1024)
                    File.Move(_path, _path + ".old" + DateTime.Now.ToString("yyyyMMddHHmmss"));
            }
            catch { _path = null; }
        }

        public static void Write(string s)
        {
            var line = DateTime.Now.ToString("MM-dd HH:mm:ss") + "  " + s;
            Console.WriteLine(line);
            if (_path == null) return;
            lock (Gate)
            {
                try { File.AppendAllText(_path, line + "\r\n", new UTF8Encoding(false)); } catch { }
            }
        }

        public static void Warn(string s) { Write("[!] " + s); }
        public static void Info(string s) { Write("[·] " + s); }
        public static void Ok(string s) { Write("[+] " + s); }
    }
}
