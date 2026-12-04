using System;
using System.Collections.Generic;

namespace NcreShield
{
    /// <summary>包处理结果：引擎告诉调用方这个包该怎么办。</summary>
    enum Verdict
    {
        Pass,        // 原样放行
        Drop,        // 丢弃
        Modified     // 已就地改写，放行
    }

    /// <summary>
    /// 纯逻辑层：给定一个 IP 包字节数组，决定放行/丢弃/改写。
    /// 与 WinDivert 完全解耦，便于用真实抓包做重放测试。
    ///
    /// 缓冲区约定：调用方提供完整 IP 包（从 IPv4 头开始），长度可变但容量固定；
    /// 本层只做**等长就地改写**，绝不改变包长，因此不需要重新分配。
    /// </summary>
    sealed class PacketCore
    {
        readonly ShieldConfig _cfg;
        MediaSource _media;

        readonly Dictionary<int, byte[]> _frameCache = new Dictionary<int, byte[]>();
        int _w = 80, _h = 60;

        public long StatHeartbeat, StatLantTotal, StatLantRewritten, StatLantPassthru;
        public long StatInboundDropped, StatFramesBuilt, StatErrors;
        public long StatRemoteViewBlocked, StatCommandBlocked, StatTcpBlocked;
        public string LastError = "";

        public PacketCore(ShieldConfig cfg) { _cfg = cfg; }

        public void SetMedia(MediaSource m)
        {
            var old = _media;
            _media = m;
            _frameCache.Clear();
            if (old != null) try { old.Dispose(); } catch { }
        }

        public MediaSource Media { get { return _media; } }

        public void ResetStats()
        {
            StatHeartbeat = StatLantTotal = StatLantRewritten = StatLantPassthru = 0;
            StatInboundDropped = StatFramesBuilt = StatErrors = 0;
            StatRemoteViewBlocked = StatCommandBlocked = StatTcpBlocked = 0;
        }

        /// <summary>
        /// 处理一个 IPv4 包。ipOff 是 IP 头在 buf 中的偏移（允许前面有以太网头）。
        /// 返回 Modified 时 buf 内数据已被就地改写。
        /// </summary>
        public Verdict Process(byte[] buf, int ipOff, int capLen, bool outbound)
        {
            if (ipOff < 0 || ipOff + 20 > capLen) return Verdict.Pass;
            int proto = buf[ipOff + 9];

            if (proto == 6) return ProcessTcp(buf, ipOff, capLen, outbound);
            if (proto != 17) return Verdict.Pass;          // 其余不碰

            int ihl = (buf[ipOff] & 0x0F) * 4;
            if (ihl < 20 || ipOff + ihl + 8 > capLen) return Verdict.Pass;
            int udp = ipOff + ihl;

            int sp = (buf[udp] << 8) | buf[udp + 1];
            int dp = (buf[udp + 2] << 8) | buf[udp + 3];
            int ulen = ((buf[udp + 4] << 8) | buf[udp + 5]) - 8;
            if (ulen <= 0 || udp + 8 + ulen > capLen) return Verdict.Pass;
            int pay = udp + 8;

            // 心跳：原样放行，教师端"在线"的唯一依据
            if (sp == _cfg.HeartbeatPort || dp == _cfg.HeartbeatPort)
            {
                StatHeartbeat++;
                return Verdict.Pass;
            }

            // ---- 教师发来的控制面 ----
            if (!outbound)
            {
                // MESS：拦住「启动连续投屏」那条，其余（点名/公告/聊天）放行
                if (ulen >= 16 && buf[pay] == 'M' && buf[pay + 1] == 'E'
                    && buf[pay + 2] == 'S' && buf[pay + 3] == 'S')
                {
                    if (_cfg.BlockRemoteView && MessPacket.IsRemoteViewStart(buf, pay, ulen))
                    {
                        StatRemoteViewBlocked++;
                        return Verdict.Drop;
                    }
                    return Verdict.Pass;
                }

                // COMD 命令事务：锁屏、关机、远程运行等都在这里。
                // 单独由 BlockCommand 管，不受 BlockInbound 影响 —— 否则它
                // 无论开关如何都会被 BlockInbound 丢掉，开关就失去意义了。
                if (ComdPacket.IsCommand(buf, pay, ulen))
                {
                    if (_cfg.BlockCommand)
                    {
                        int cmd = ComdPacket.CommandId(buf, pay, ulen);
                        // 结构读不出来就整条丢（宁可多拦），能读出来就只丢危险的那几种
                        if (cmd < 0 || ComdPacket.IsDestructive(cmd))
                        {
                            StatCommandBlocked++;
                            return Verdict.Drop;
                        }
                    }
                    return Verdict.Pass;
                }
            }

            if (sp != _cfg.LantPort && dp != _cfg.LantPort) return Verdict.Pass;

            // 入站：教师下发的组播/单播广播
            if (!outbound)
            {
                if (_cfg.BlockInbound)
                {
                    StatInboundDropped++;
                    return Verdict.Drop;
                }
                return Verdict.Pass;
            }

            StatLantTotal++;

            LantHeader h;
            int dataPos;
            if (!LantHeader.TryParse(buf, pay, ulen, out h, out dataPos))
            {
                StatLantPassthru++;      // DENT/SRNT 等，放行
                return Verdict.Pass;
            }

            if (!_cfg.FreezeScreen) { StatLantPassthru++; return Verdict.Pass; }

            byte[] frame = FrameFor(h, buf, dataPos);
            if (frame == null) { StatLantPassthru++; return Verdict.Pass; }

            int n = (int)h.FragLen;
            int from = (int)h.Offset;
            if (from < 0 || n <= 0 || from + n > frame.Length) { StatLantPassthru++; return Verdict.Pass; }

            Buffer.BlockCopy(frame, from, buf, dataPos, n);
            if (!_cfg.PreserveTailByte)
                buf[dataPos + n] = LantBuilder.TailFor(h.Seq, h.Offset, h.Total, h.FragLen);
            Ip4.FixIp(buf, ipOff);        // 抓到的原包常是 offload 前的未填值，这里补成合法值
            Ip4.FixUdp(buf, ipOff);
            StatLantRewritten++;
            return Verdict.Modified;
        }

        /// <summary>
        /// TCP：只处理 4806 连续投屏那条。默认不挡（见配置 BlockDesktopTcp），
        /// 留着是为了在 feature=8 被绕过时还有第二道。
        /// </summary>
        Verdict ProcessTcp(byte[] buf, int ipOff, int capLen, bool outbound)
        {
            if (!_cfg.BlockDesktopTcp) return Verdict.Pass;

            int ihl = (buf[ipOff] & 0x0F) * 4;
            if (ihl < 20 || ipOff + ihl + 20 > capLen) return Verdict.Pass;
            int tcp = ipOff + ihl;
            int sp = (buf[tcp] << 8) | buf[tcp + 1];
            int dp = (buf[tcp + 2] << 8) | buf[tcp + 3];

            // 方向要和端口配对：进出两条都要挡，
            // 教师连进来时目的端口是 4806，学生回包时源端口是 4806。
            bool hit = outbound
                ? (sp == _cfg.DesktopTcpPort)
                : (dp == _cfg.DesktopTcpPort);
            if (!hit) return Verdict.Pass;

            StatTcpBlocked++;
            return Verdict.Drop;
        }

        byte[] FrameFor(LantHeader h, byte[] buf, int dataPos)
        {
            int total = (int)h.Total;
            byte[] cached;
            if (_frameCache.TryGetValue(total, out cached)) return cached;

            if (h.IsFirstFrag)
            {
                int w = _w, hh = _h;
                try { ReadJpegSize(buf, dataPos, dataPos + (int)h.FragLen, ref w, ref hh); } catch { }
                if (w > 0 && hh > 0) { _w = w; _h = hh; }
            }

            byte[] jpeg;
            try
            {
                var src = _media != null ? _media.Frame(_w, _h, DateTime.Now) : null;
                if (src == null)
                {
                    using (var ph = new PlaceholderSource().Frame(_w, _h, DateTime.Now))
                        jpeg = JpegCodec.EncodeExact(ph, _w, _h, total);
                }
                else
                {
                    using (src) jpeg = JpegCodec.EncodeExact(src, _w, _h, total);
                }
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                StatErrors++;
                return null;
            }

            if (_frameCache.Count > 6) _frameCache.Clear();
            _frameCache[total] = jpeg;
            StatFramesBuilt++;
            return jpeg;
        }

        static void ReadJpegSize(byte[] p, int from, int to, ref int w, ref int h)
        {
            int i = from + 2;
            while (i + 9 < to)
            {
                if (p[i] != 0xFF) { i++; continue; }
                byte m = p[i + 1];
                if (m == 0xD8 || m == 0xD9 || (m >= 0xD0 && m <= 0xD7)) { i += 2; continue; }
                int seg = (p[i + 2] << 8) | p[i + 3];
                if (seg < 2) return;
                if (m >= 0xC0 && m <= 0xC3)
                {
                    if (i + 9 >= to) return;
                    h = (p[i + 5] << 8) | p[i + 6];
                    w = (p[i + 7] << 8) | p[i + 8];
                    return;
                }
                i += 2 + seg;
            }
        }
    }
}
