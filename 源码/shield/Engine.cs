using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace NcreShield
{
    /// <summary>
    /// WinDivert 驱动层。把包送进 PacketCore，按裁决放行/丢弃。
    /// 过滤表达式只圈课堂软件用到的 UDP 端口，其余流量完全不经过本程序。
    /// </summary>
    sealed class Engine
    {
        readonly ShieldConfig _cfg;
        readonly PacketCore _core;
        WinDivertHandle _wd;
        Thread _thread;
        volatile bool _stop;

        public volatile bool Running;

        public Engine(ShieldConfig cfg, PacketCore core)
        {
            _cfg = cfg;
            _core = core;
        }

        public void SetMedia(MediaSource m) { _core.SetMedia(m); }

        public PacketCore Core { get { return _core; } }

        public void Start()
        {
            _stop = false;
            string filter = BuildFilter();
            Log.Info("过滤规则：" + filter);
            _wd = WinDivertHandle.Open(filter);
            Log.Ok("WinDivert 已就绪，驱动版本 " + _wd.DriverVersion);
            Running = true;
            _thread = new Thread(Loop) { IsBackground = true, Name = "shield-loop" };
            _thread.Start();
        }

        public void Stop()
        {
            _stop = true;
            Running = false;
            try { if (_thread != null) _thread.Join(1500); } catch { }
            try { if (_wd != null) _wd.Dispose(); } catch { }
            _wd = null;
        }

        string BuildFilter()
        {
            var parts = new List<string>();
            parts.Add("udp.DstPort == " + _cfg.LantPort);
            parts.Add("udp.SrcPort == " + _cfg.LantPort);
            parts.Add("udp.DstPort == " + _cfg.HeartbeatPort);
            parts.Add("udp.SrcPort == " + _cfg.HeartbeatPort);

            // 会话通道：MESS 的远程观看通知从这里下发
            if (_cfg.BlockRemoteView || _cfg.BlockCommand)
            {
                parts.Add("udp.DstPort == " + _cfg.SessionPort);
                parts.Add("udp.SrcPort == " + _cfg.SessionPort);
            }

            // 4806/TCP 连续投屏（默认不挡）
            if (_cfg.BlockDesktopTcp)
            {
                parts.Add("tcp.DstPort == " + _cfg.DesktopTcpPort);
                parts.Add("tcp.SrcPort == " + _cfg.DesktopTcpPort);
            }
            foreach (var raw in _cfg.BlockPorts)
            {
                var s = (raw ?? "").Trim().ToLowerInvariant();
                if (s.Length == 0) continue;
                bool tcp = s.EndsWith("/tcp"), udp = s.EndsWith("/udp");
                var digits = new string(s.TakeWhile(char.IsDigit).ToArray());
                if (digits.Length == 0) continue;
                if (tcp) { parts.Add("tcp.DstPort == " + digits); parts.Add("tcp.SrcPort == " + digits); }
                if (udp) { parts.Add("udp.DstPort == " + digits); parts.Add("udp.SrcPort == " + digits); }
            }
            return "(" + string.Join(" or ", parts.ToArray()) + ")";
        }

        void Loop()
        {
            while (!_stop)
            {
                int len; bool outbound; int layer;
                if (!_wd.Receive(out len, out outbound, out layer))
                {
                    if (_stop) break;
                    Thread.Sleep(5);
                    continue;
                }

                int ip;
                Verdict v;
                try
                {
                    ip = Ip4.IpOffset(_wd.Packet, len);
                    v = ip < 0 ? Verdict.Pass : _core.Process(_wd.Packet, ip, len, outbound);
                }
                catch (Exception ex)
                {
                    Log.Warn("处理报文出错：" + ex.Message);
                    v = Verdict.Pass;
                }

                if (v == Verdict.Drop) continue;
                _wd.Send(len, outbound);
            }
        }
    }
}
