using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace NcreShield
{
    /// <summary>
    /// 控制面报文的识别与拦截测试。
    /// 用逆向得到的确切字节构造报文，逐条验证「该拦的拦住、不该拦的放行」。
    /// </summary>
    static class Proto2Test
    {
        static int _fail;
        static void Check(bool c, string what)
        {
            Console.WriteLine((c ? "  PASS  " : "  FAIL  ") + what);
            if (!c) _fail++;
        }

        static byte[] Hex(string s)
        {
            s = s.Replace(" ", "").Replace("\n", "").Replace("\r", "");
            var b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }

        static byte[] Ip(string s) { return System.Net.IPAddress.Parse(s).GetAddressBytes(); }

        static byte[] Wrap(string src, string dst, int sp, int dp, byte[] payload, byte proto)
        {
            int tot = 20 + (proto == 17 ? 8 : 20) + payload.Length;
            var p = new byte[tot];
            p[0] = 0x45; p[2] = (byte)(tot >> 8); p[3] = (byte)tot;
            p[6] = 0x40; p[8] = 64; p[9] = proto;
            Buffer.BlockCopy(Ip(src), 0, p, 12, 4);
            Buffer.BlockCopy(Ip(dst), 0, p, 16, 4);
            long s = 0;
            for (int i = 0; i < 20; i += 2) s += (p[i] << 8) | p[i + 1];
            while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
            ushort c = (ushort)(~s & 0xFFFF);
            p[10] = (byte)(c >> 8); p[11] = (byte)c;
            if (proto == 17)
            {
                p[20] = (byte)(sp >> 8); p[21] = (byte)sp;
                p[22] = (byte)(dp >> 8); p[23] = (byte)dp;
                int ul = 8 + payload.Length;
                p[24] = (byte)(ul >> 8); p[25] = (byte)ul;
                Buffer.BlockCopy(payload, 0, p, 28, payload.Length);
            }
            else
            {
                p[20] = (byte)(sp >> 8); p[21] = (byte)sp;
                p[22] = (byte)(dp >> 8); p[23] = (byte)dp;
                p[32] = 0x50;
                Buffer.BlockCopy(payload, 0, p, 40, payload.Length);
            }
            return p;
        }

        static byte[] U32(uint v) { return BitConverter.GetBytes(v); }

        static byte[] Cat(params byte[][] parts)
        {
            int n = 0; foreach (var p in parts) n += p.Length;
            var o = new byte[n]; int i = 0;
            foreach (var p in parts) { Buffer.BlockCopy(p, 0, o, i, p.Length); i += p.Length; }
            return o;
        }

        /// <summary>MESS 信封 + payload。</summary>
        static byte[] Mess(string rcptIp, byte[] payload)
        {
            return Cat(Encoding.ASCII.GetBytes("MESS"), U32(1), U32(1), Ip(rcptIp), payload);
        }

        /// <summary>按真实报文头构造一条 COMD 命令。</summary>
        static byte[] RealHead(int cmd, string tea)
        {
            var b = new byte[0x38 + 16];
            Buffer.BlockCopy(Encoding.ASCII.GetBytes("DMOC"), 0, b, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(0x10000u), 0, b, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)(b.Length - 28)), 0, b, 8, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(20000u), 0, b, 0x1C, 4);
            Buffer.BlockCopy(Ip(tea), 0, b, 0x20, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(16u), 0, b, 0x24, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(16u), 0, b, 0x28, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(0x200u), 0, b, 0x2C, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)cmd), 0, b, 0x34, 4);
            return b;
        }

        static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            const string STU = "10.130.27.53";
            const string TEA = "10.130.27.251";

            Console.WriteLine("[1] MESS 信封解析");

            // 真实抓到的 MESS 头：MESS 01 000000 01 000000 <ip> ...
            var real = Hex("4d45535301000000010000000a821bfb1a00000000000000000000030700000004000000ffffffff4e00");
            int pay = MessPacket.PayloadOffset(real, 0, real.Length);
            Check(pay == 16, "接收者 1 个时 payload 起点 = 16（实际 " + pay + "）");
            Check(!MessPacket.IsRemoteViewStart(real, 0, real.Length), "feature=7 的上报不误判为启投屏");

            Console.WriteLine("[2] 远程观看启动通知（feature=8）");

            // 构造 617 字节 payload：len=617, feature=8, flags=0x80000000, 604 参数, 1 尾
            var pv = new byte[617];
            Buffer.BlockCopy(U32(617), 0, pv, 0, 4);
            Buffer.BlockCopy(U32(8), 0, pv, 4, 4);
            Buffer.BlockCopy(U32(0x80000000), 0, pv, 8, 4);
            Buffer.BlockCopy(Ip(TEA), 0, pv, 12 + 4, 4);
            var viewStart = Mess(STU, pv);
            Check(MessPacket.IsRemoteViewStart(viewStart, 0, viewStart.Length), "识别出 feature=8 启投屏");

            var core = new PacketCore(new ShieldConfig());
            core.SetMedia(new PlaceholderSource());
            var pkt = Wrap(TEA, STU, 5512, 5512, viewStart, 17);
            var copy = new byte[pkt.Length + 32];
            Buffer.BlockCopy(pkt, 0, copy, 0, pkt.Length);
            var v = core.Process(copy, 0, pkt.Length, false);
            Check(v == Verdict.Drop, "入站 feature=8 被丢弃");
            Check(core.StatRemoteViewBlocked == 1, "计数 +1");

            Console.WriteLine("[3] 该放行的不能被误杀");

            // 停投屏（feature=0, flags=0）
            var stop = Mess(STU, Cat(U32(13), U32(0), U32(0), new byte[] { 0 }));
            Check(!MessPacket.IsRemoteViewStart(stop, 0, stop.Length), "停止通知不误判为启动");
            var s2 = new byte[Wrap(TEA, STU, 5512, 5512, stop, 17).Length + 32];
            var pk2 = Wrap(TEA, STU, 5512, 5512, stop, 17);
            Buffer.BlockCopy(pk2, 0, s2, 0, pk2.Length);
            Check(core.Process(s2, 0, pk2.Length, false) == Verdict.Pass, "停止通知放行");

            // 点名/公告类 MESS（category 不是 8）
            var anno = Mess(STU, Cat(U32(16), U32(0x100000), U32(0), U32(0)));
            var pk3 = Wrap(TEA, STU, 5512, 5512, anno, 17);
            var c3 = new byte[pk3.Length + 32];
            Buffer.BlockCopy(pk3, 0, c3, 0, pk3.Length);
            Check(core.Process(c3, 0, pk3.Length, false) == Verdict.Pass, "信息请求 MESS 放行（点名不受影响）");

            Console.WriteLine("[4] COMD 命令事务");

            var cmd = Cat(Encoding.ASCII.GetBytes("DMOC"), U32(0x10000), U32(0x0D + 16),
                          new byte[16], U32(20000), Ip(TEA), U32(16), new byte[16]);
            var pk4 = Wrap(TEA, STU, 4705, 4705, cmd, 17);
            var c4 = new byte[pk4.Length + 32];
            Buffer.BlockCopy(pk4, 0, c4, 0, pk4.Length);
            Check(core.Process(c4, 0, pk4.Length, false) == Verdict.Drop, "COMD 命令被丢弃（锁屏/关机走这里）");
            Check(core.StatCommandBlocked == 1, "命令计数 +1");

            Console.WriteLine("[4b] 按 cmdId 精细判断");

            var check = new PacketCore(new ShieldConfig());
            check.SetMedia(new PlaceholderSource());

            int[][] destructive = {
                new[]{0x02}, new[]{0x06}, new[]{0x0A}, new[]{0x0B},
                new[]{0x0F}, new[]{0x12}, new[]{0x13}, new[]{0x14},
                new[]{0x15}, new[]{0x18}
            };
            foreach (var d in destructive)
            {
                int want = d[0];
                var pkt0 = RealHead(want, TEA);
                int got = ComdPacket.CommandId(pkt0, 0, pkt0.Length);
                Check(got == want && ComdPacket.IsDestructive(got),
                    string.Format("cmdId 0x{0:X2} 识别且判定为危险", want));
            }

            Check(ComdPacket.CommandId(RealHead(0x05, TEA), 0, RealHead(0x05, TEA).Length) == 0x05
                  && !ComdPacket.IsDestructive(0x05), "cmdId 0x05（改显示名）不算危险，放行");

            // 强制位要去掉再判断
            var forced = RealHead(0x14 | 0x10000000, TEA);
            Check(ComdPacket.CommandId(forced, 0, forced.Length) == 0x14,
                "带 0x10000000 强制位时仍读出 cmdId=0x14");

            // 结构坏掉要整条丢
            var broken = RealHead(0x14, TEA);
            Buffer.BlockCopy(U32(0xDEAD), 0, broken, 0x24, 4);   // payload 长度对不上
            Check(ComdPacket.CommandId(broken, 0, broken.Length) == -1, "结构不一致时返回 -1");

            var brokenPkt = Wrap(TEA, STU, 4705, 4705, broken, 17);
            var cb = new byte[brokenPkt.Length + 32];
            Buffer.BlockCopy(brokenPkt, 0, cb, 0, brokenPkt.Length);
            Check(check.Process(cb, 0, brokenPkt.Length, false) == Verdict.Drop,
                "结构坏掉的 COMD 整条丢弃（宁可多拦）");

            var nodmoc = new PacketCore(new ShieldConfig { BlockCommand = false });
            nodmoc.SetMedia(new PlaceholderSource());
            var c5 = new byte[pk4.Length + 32];
            Buffer.BlockCopy(pk4, 0, c5, 0, pk4.Length);
            Check(nodmoc.Process(c5, 0, pk4.Length, false) == Verdict.Pass, "关掉 BlockCommand 后放行");

            Console.WriteLine("[5] 4806/TCP");

            var tcpPkt = Wrap(TEA, STU, 40000, 4806, new byte[20], 6);
            // Wrap 里 IP 总长按 proto==6 已按 20+20+payload 算过
            var offCore = new PacketCore(new ShieldConfig());
            offCore.SetMedia(new PlaceholderSource());
            var t1 = new byte[tcpPkt.Length + 32];
            Buffer.BlockCopy(tcpPkt, 0, t1, 0, tcpPkt.Length);
            Check(offCore.Process(t1, 0, tcpPkt.Length, false) == Verdict.Pass, "默认不挡 4806");

            var onCore = new PacketCore(new ShieldConfig { BlockDesktopTcp = true });
            onCore.SetMedia(new PlaceholderSource());
            var t2 = new byte[tcpPkt.Length + 32];
            Buffer.BlockCopy(tcpPkt, 0, t2, 0, tcpPkt.Length);
            Check(onCore.Process(t2, 0, tcpPkt.Length, false) == Verdict.Drop, "开启后挡 4806");

            var other = Wrap(TEA, STU, 40000, 445, new byte[20], 6);
            var t3 = new byte[other.Length + 32];
            Buffer.BlockCopy(other, 0, t3, 0, other.Length);
            Check(onCore.Process(t3, 0, other.Length, false) == Verdict.Pass, "4806 之外的 TCP 不受影响");

            Console.WriteLine("[6] 心跳必须永远放行");

            var hb = Hex("4E495051000001000F00000069D7056B304E484BB061CE587B6523590A821B352875D889E9720000000000");
            var hbp = Wrap(STU, TEA, 61554, 4809, hb, 17);
            var hc = new byte[hbp.Length + 32];
            Buffer.BlockCopy(hbp, 0, hc, 0, hbp.Length);
            Check(core.Process(hc, 0, hbp.Length, true) == Verdict.Pass, "4809 心跳原样放行");
            bool same = true;
            for (int i = 0; i < hbp.Length; i++) if (hc[i] != hbp[i]) { same = false; break; }
            Check(same, "心跳一字节未改");

            Console.WriteLine();
            Console.WriteLine(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
            Environment.Exit(_fail == 0 ? 0 : 1);
        }
    }
}
