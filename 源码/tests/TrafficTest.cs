using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace NcreShield
{
    /// <summary>
    /// 真实流量验证：本机开 UDP 收端模拟教师机，
    /// 4705（应被挡）与 4809（应放行）各发一串包，比对到达数量。
    /// 收包用非阻塞 socket + Poll，避免线程阻塞。
    /// </summary>
    static class TrafficTest
    {
        static int _fail;
        static readonly string LogPath = @"\\Mac\Home\ncre_vm\traffic.log";

        static void W(string s)
        {
            try { File.AppendAllText(LogPath, s + "\r\n", Encoding.UTF8); } catch { }
        }

        static void Check(bool c, string what)
        {
            W((c ? "  PASS  " : "  FAIL  ") + what);
            if (!c) _fail++;
        }

        sealed class Listener : IDisposable
        {
            readonly Socket _s;
            public int Count;
            volatile bool _stop;
            Thread _t;
            public int Port;

            public Listener(int port)
            {
                Port = port;
                _s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                _s.Bind(new IPEndPoint(IPAddress.Loopback, port));
                _s.Blocking = false;
                _t = new Thread(() =>
                {
                    var buf = new byte[2048];
                    while (!_stop)
                    {
                        try
                        {
                            if (_s.Poll(20000, SelectMode.SelectRead))
                            {
                                var n = _s.Receive(buf);
                                if (n > 0) Interlocked.Increment(ref Count);
                            }
                        }
                        catch { }
                    }
                }) { IsBackground = true };
                _t.Start();
            }

            public void Stop()
            {
                _stop = true;
                try { _t.Join(800); } catch { }
            }

            public void Dispose()
            {
                Stop();
                try { _s.Close(); } catch { }
            }
        }

        static void SendMany(int dstPort, int count, int delayMs)
        {
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                var payload = Encoding.ASCII.GetBytes("LANT-test-payload-0123456789");
                var ep = new IPEndPoint(IPAddress.Loopback, dstPort);
                for (int i = 0; i < count; i++)
                {
                    try { s.SendTo(payload, ep); } catch { }
                    Thread.Sleep(delayMs);
                }
            }
        }

        static void Main()
        {
            try { File.WriteAllText(LogPath, "", Encoding.UTF8); } catch { }
            try { Run(); }
            catch (Exception ex) { W("EXCEPTION " + ex.GetType().Name + ": " + ex.Message); _fail++; }
            W("");
            W(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
        }

        static void Run()
        {
            W("真实流量验证（本机回环，非阻塞收包）");

            W("[1] 未装规则：基线");
            {
                W("    建 4705 收端");
                var l1 = new Listener(4705); W("    ok");
                W("    建 4809 收端");
                var l2 = new Listener(4809); W("    ok");
                {
                    Thread.Sleep(150);
                    SendMany(4705, 20, 30);
                    SendMany(4809, 20, 30);
                    Thread.Sleep(500);
                    W("    4705 收到 " + l1.Count + " / 20 包");
                    W("    4809 收到 " + l2.Count + " / 20 包");
                    Check(l1.Count >= 18 && l2.Count >= 18, "无规则时两个端口都能通");
                }
                l1.Dispose(); l2.Dispose();
            }

            W("[2] 装上防火墙规则");
            var cfg = new ShieldConfig();
            FirewallMode.Apply(cfg, FirewallMode.DetectPrograms(), W);
            W("    已装 " + FirewallMode.ActiveRules().Count + " 条");

            W("[3] 装了规则后");
            {
                using (var l1 = new Listener(4705))
                using (var l2 = new Listener(4809))
                {
                    Thread.Sleep(150);
                    SendMany(4705, 20, 30);
                    SendMany(4809, 20, 30);
                    Thread.Sleep(500);
                    W("    4705 收到 " + l1.Count + " / 20 包");
                    W("    4809 收到 " + l2.Count + " / 20 包");
                    Check(l1.Count == 0, "画面上传端口 4705 被完全挡住（教师端停止刷新）");
                    Check(l2.Count >= 18, "心跳端口 4809 不受影响（教师端仍看到在线）");
                }
            }

            W("[4] 清除规则后恢复");
            FirewallMode.Remove(W);
            {
                using (var l1 = new Listener(4705))
                {
                    Thread.Sleep(150);
                    SendMany(4705, 12, 30);
                    Thread.Sleep(500);
                    W("    4705 收到 " + l1.Count + " / 12 包");
                    Check(l1.Count >= 10, "清除规则后 4705 恢复正常（可回滚）");
                }
            }
        }
    }
}
