using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;

namespace NcreShield
{
    /// <summary>
    /// 用机房真实抓包做端到端重放：原始 LANT 包 -> PacketCore -> 输出的包。
    /// 断言：1) 每个包长度不变 2) IP/UDP 校验和正确 3) 头字段未被改动
    ///       4) 按教师端逻辑重组出的画面是一张合法、尺寸正确、内容为预设素材的 JPEG
    /// </summary>
    static class ReplayTest
    {
        static int _fail;
        static void Check(bool c, string what)
        {
            Console.WriteLine((c ? "  PASS  " : "  FAIL  ") + what);
            if (!c) _fail++;
        }

        static List<byte[]> Load(string path)
        {
            var d = File.ReadAllBytes(path);
            var list = new List<byte[]>();
            int i = 0;
            while (i + 4 <= d.Length)
            {
                int n = BitConverter.ToInt32(d, i); i += 4;
                if (n <= 0 || i + n > d.Length) break;
                var b = new byte[n];
                Buffer.BlockCopy(d, i, b, 0, n);
                list.Add(b);
                i += n;
            }
            return list;
        }

        // 让教师端能认的固定素材：纯色 + 醒目文字
        sealed class SolidSource : MediaSource
        {
            readonly Color _c;
            public SolidSource(Color c) { _c = c; }
            public override Bitmap Frame(int w, int h, DateTime now)
            {
                var b = new Bitmap(w, h, PixelFormat.Format24bppRgb);
                using (var g = Graphics.FromImage(b))
                {
                    g.Clear(_c);
                    using (var f = new Font("Arial", Math.Max(4f, h / 8f)))
                    using (var br = new SolidBrush(Color.White))
                        g.DrawString("ZK", f, br, 1, 1);
                }
                return b;
            }
            public override string Describe() { return "solid"; }
        }

        static ushort Cks(byte[] p, int off, int len, long seed)
        {
            long s = seed;
            for (int i = off; i < off + len; i += 2)
            {
                int w = (p[i] << 8) | (i + 1 < off + len ? p[i + 1] : 0);
                s += w;
            }
            while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
            return (ushort)(~s & 0xFFFF);
        }

        static bool IpOk(byte[] p)
        {
            int ihl0 = (p[0] & 0xF) * 4;
            if (p[10] == 0 && p[11] == 0) return false;              // 改写后必须已填
            if (p[ihl0 + 6] == 0 && p[ihl0 + 7] == 0) return false;   // 同上
            if (Cks(p, 0, ihl0, 0) != 0) return false;
            int ihl = (p[0] & 0xF) * 4;
            int ulen = (p[ihl + 4] << 8) | p[ihl + 5];
            if ((p[ihl + 6] == 0 && p[ihl + 7] == 0)) return true;  // IPv4 允许 UDP 校验和为 0
            long seed = 0;
            seed += (p[12] << 8) | p[13];
            seed += (p[14] << 8) | p[15];
            seed += (p[16] << 8) | p[17];
            seed += (p[18] << 8) | p[19];
            seed += 17 + ulen;
            return Cks(p, ihl, ulen, seed) == 0;
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            string bin = args.Length > 0 ? args[0] : @"C:\replay\lant_packets.bin";
            string outDir = args.Length > 1 ? args[1] : @"C:\replay\out";
            Directory.CreateDirectory(outDir);

            var pkts = Load(bin);
            Console.WriteLine("载入 " + pkts.Count + " 个真实 LANT 包");

            // 先统计原始帧数与每帧 tot
            var frameTot = new Dictionary<uint, uint>();
            foreach (var p in pkts)
            {
                var h = new LantHeader(); int dp2;
                if (!LantHeader.TryParse(p, 28, p.Length - 28, out h, out dp2)) continue;
                if (h.IsFirstFrag) frameTot[h.Seq] = h.Total;
            }
            Console.WriteLine("其中完整/首片帧 " + frameTot.Count + " 个");

            // ---- 演练 1：默认配置（冻结屏幕 + 保持心跳 + 拦入站）----
            var cfg = new ShieldConfig();
            var core = new PacketCore(cfg);
            var purple = Color.FromArgb(96, 44, 140);
            core.SetMedia(new SolidSource(purple));

            var frames = new Dictionary<uint, byte[]>();
            var totals = new Dictionary<uint, uint>();
            int lenBad = 0, ipBad = 0, hdrBad = 0, rewritten = 0, passed = 0;

            foreach (var orig in pkts)
            {
                var buf = new byte[orig.Length + 64];       // 给容量余量，模拟 WinDivert 缓冲
                Buffer.BlockCopy(orig, 0, buf, 0, orig.Length);

                var v = core.Process(buf, 0, orig.Length, true);

                int newTot = (buf[2] << 8) | buf[3];
                if (newTot != orig.Length) { lenBad++; continue; }

                if (v == Verdict.Drop) continue;
                // 只校验被改写的包：原包常是网卡 offload 前的未填校验和，不代表错误
                if (v == Verdict.Modified && !IpOk(buf)) ipBad++;

                LantHeader h0, h1; int d0, d1;
                bool p0 = LantHeader.TryParse(orig, 28, orig.Length - 28, out h0, out d0);
                bool p1 = LantHeader.TryParse(buf, 28, orig.Length - 28, out h1, out d1);
                if (p0 != p1) { hdrBad++; continue; }
                if (p0 && p1)
                {
                    bool same = h0.Seq == h1.Seq && h0.Total == h1.Total && h0.Offset == h1.Offset
                             && h0.FragLen == h1.FragLen && h0.Session.SequenceEqual(h1.Session)
                             && h0.SourceIp.SequenceEqual(h1.SourceIp)
                             && h0.Magic.SequenceEqual(h1.Magic) && h0.Version.SequenceEqual(h1.Version)
                             && h0.BodyLen == h1.BodyLen;
                    if (!same) hdrBad++;

                    if (v == Verdict.Modified) rewritten++; else passed++;

                    // 按教师端逻辑重组
                    if (!frames.ContainsKey(h1.Seq)) frames[h1.Seq] = new byte[h1.Total];
                    Buffer.BlockCopy(buf, d1, frames[h1.Seq], (int)h1.Offset, (int)h1.FragLen);
                    totals[h1.Seq] = h1.Total;
                }
            }

            Console.WriteLine("[1] 报文层校验");
            Check(lenBad == 0, "包长零变化（" + lenBad + " 个异常）");
            Check(ipBad == 0, "IP/UDP 校验和全部正确（" + ipBad + " 个错误）");
            Check(hdrBad == 0, "LANT 头字段（seq/tot/off/fl/会话GUID/源IP）零改动（" + hdrBad + " 个异常）");
            Check(rewritten > 300, "改写了 " + rewritten + " 个分片，原样放行 " + passed + " 个");
            Check(core.StatErrors == 0, "编码零错误（" + core.LastError + "）");

            Console.WriteLine("[2] 画面内容校验");
            int goodFrames = 0, badFrames = 0;
            var seenTot = new HashSet<uint>();
            foreach (var kv in frames)
            {
                var j = kv.Value;
                uint tot = totals[kv.Key];
                try
                {
                    using (var ms = new MemoryStream(j))
                    using (var bmp = new Bitmap(ms))
                    {
                        bool sizeOk = bmp.Width == 80 && bmp.Height == 60;
                        // 取中心像素，必须是预设色（JPEG 有损，给容差）
                        var c = bmp.GetPixel(bmp.Width / 2, bmp.Height / 2);
                        int dr = Math.Abs(c.R - purple.R), dg = Math.Abs(c.G - purple.G), db = Math.Abs(c.B - purple.B);
                        bool colorOk = dr + dg + db < 90;
                        bool jpegOk = j.Length > 4 && j[0] == 0xFF && j[1] == 0xD8
                                   && j[j.Length - 2] == 0xFF && j[j.Length - 1] == 0xD9;
                        if (sizeOk && colorOk && jpegOk) goodFrames++;
                        else
                        {
                            badFrames++;
                            if (badFrames <= 5)
                                Console.WriteLine("    seq=" + kv.Key + " tot=" + tot + " " + bmp.Width + "x" + bmp.Height
                                    + " rgb=" + c.R + "," + c.G + "," + c.B + " jpeg=" + jpegOk);
                        }
                    }
                }
                catch (Exception ex)
                {
                    badFrames++;
                    if (badFrames <= 5) Console.WriteLine("    seq=" + kv.Key + " 解码失败 " + ex.Message);
                }
                seenTot.Add(tot);
                if (seenTot.Count <= 4 || tot > 2300)
                    File.WriteAllBytes(Path.Combine(outDir, "frame_" + kv.Key + "_" + tot + ".jpg"), j);
            }
            Check(badFrames == 0, goodFrames + " 帧全部为 80x60、预设色、合法 JPEG（失败 " + badFrames + "）");

            // ---- 演练 2：心跳必须原样放行 ----
            Console.WriteLine("[3] 心跳与入站策略");
            var hb = BuildHeartbeat();
            var core2 = new PacketCore(new ShieldConfig());
            core2.SetMedia(new SolidSource(Color.Gray));
            var copy = new byte[hb.Length + 32];
            Buffer.BlockCopy(hb, 0, copy, 0, hb.Length);
            var v2 = core2.Process(copy, 0, hb.Length, true);
            bool hbSame = true;
            for (int i = 0; i < hb.Length; i++) if (copy[i] != hb[i]) { hbSame = false; break; }
            Check(v2 == Verdict.Pass && hbSame, "4809 心跳原样放行，一字节不改（教师端据此判定在线）");

            var mcast = BuildInboundBroadcast();
            var core3 = new PacketCore(new ShieldConfig());
            core3.SetMedia(new SolidSource(Color.Gray));
            var v3 = core3.Process(mcast, 0, mcast.Length, false);
            Check(v3 == Verdict.Drop, "教师→学生 4705 组播广播被丢弃");

            var core4 = new PacketCore(new ShieldConfig { BlockInbound = false });
            core4.SetMedia(new SolidSource(Color.Gray));
            var v4 = core4.Process(mcast, 0, mcast.Length, false);
            Check(v4 == Verdict.Pass, "关掉「拦截教师下发」后同一包放行");

            // ---- 演练 3：关掉冻结屏幕后不应改写 ----
            var core5 = new PacketCore(new ShieldConfig { FreezeScreen = false });
            core5.SetMedia(new SolidSource(Color.Gray));
            var orig0 = pkts[0];
            var cp5 = new byte[orig0.Length + 32];
            Buffer.BlockCopy(orig0, 0, cp5, 0, orig0.Length);
            var v5 = core5.Process(cp5, 0, orig0.Length, true);
            bool p5Same = true;
            for (int i = 0; i < orig0.Length; i++) if (cp5[i] != orig0[i]) { p5Same = false; break; }
            Check(v5 == Verdict.Pass && p5Same, "关掉「定格画面」后原包一字节不改");

            Console.WriteLine();
            Console.WriteLine(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
            Console.WriteLine("输出帧样例目录：" + outDir);
            Environment.Exit(_fail == 0 ? 0 : 1);
        }

        static byte[] BuildHeartbeat()
        {
            // 直接用抓到的真实心跳载荷 43 字节
            var pl = Hex("4E495051000001000F00000069D7056B304E484BB061CE587B6523590A821B352875D889E9720000000000");
            return WrapIp("10.130.27.53", "10.130.27.251", 61554, 4809, pl);
        }

        static byte[] BuildInboundBroadcast()
        {
            var pl = Hex("4F4F4E430000010010000000196D6AF9295BB946AB958A143ECDDC260A821BFB1B00000000000004EC2B0000");
            return WrapIp("10.130.27.251", "10.130.27.53", 60863, 4705, pl);
        }

        static byte[] Hex(string s)
        {
            var b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }

        static byte[] WrapIp(string src, string dst, int sp, int dp, byte[] payload)
        {
            int tot = 20 + 8 + payload.Length;
            var p = new byte[tot];
            p[0] = 0x45; p[2] = (byte)(tot >> 8); p[3] = (byte)tot;
            p[6] = 0x40; p[8] = 64; p[9] = 17;
            Buffer.BlockCopy(System.Net.IPAddress.Parse(src).GetAddressBytes(), 0, p, 12, 4);
            Buffer.BlockCopy(System.Net.IPAddress.Parse(dst).GetAddressBytes(), 0, p, 16, 4);
            // IP 校验和
            long s = 0;
            for (int i = 0; i < 20; i += 2) s += (p[i] << 8) | p[i + 1];
            while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
            ushort c = (ushort)(~s & 0xFFFF);
            p[10] = (byte)(c >> 8); p[11] = (byte)c;
            p[20] = (byte)(sp >> 8); p[21] = (byte)sp;
            p[22] = (byte)(dp >> 8); p[23] = (byte)dp;
            p[24] = (byte)((8 + payload.Length) >> 8); p[25] = (byte)(8 + payload.Length);
            Buffer.BlockCopy(payload, 0, p, 28, payload.Length);
            return p;
        }
    }
}
