using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;

namespace NcreShield
{
    /// <summary>
    /// 用机房真实抓包做端到端重放。
    ///
    /// 断言分两层：
    ///  A. 报文层：包长不变、校验和正确、LANT 头字段零改动
    ///  B. 画面层：按教师端逻辑重组后，做一次教师端的逆变换（FLIP + Cb/Cr 反相），
    ///     得到的图必须与素材同方向、同色系。
    ///
    /// B 是关键。上一版用纯色素材测，纯色翻转和色度反相后中心像素仍是紫的，
    /// 所以漏掉了"整张图上下颠倒、颜色错乱"这个 bug。这一版用上下两色的非对称图。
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

        /// <summary>上半红、下半蓝的非对称素材。翻转或色度反相都会破坏它的上下分布。</summary>
        sealed class TopRedBottomBlue : MediaSource
        {
            public override Bitmap Frame(int w, int h, DateTime now)
            {
                var b = new Bitmap(w, h, PixelFormat.Format24bppRgb);
                using (var g = Graphics.FromImage(b))
                {
                    g.FillRectangle(Brushes.Red, 0, 0, w, h / 2);
                    g.FillRectangle(Brushes.Blue, 0, h / 2, w, h - h / 2);
                }
                return b;
            }
            public override string Describe() { return "上红下蓝"; }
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
            if (p[10] == 0 && p[11] == 0) return false;
            if (p[ihl0 + 6] == 0 && p[ihl0 + 7] == 0) return false;
            if (Cks(p, 0, ihl0, 0) != 0) return false;
            int ulen = (p[ihl0 + 4] << 8) | p[ihl0 + 5];
            long seed = 0;
            seed += (p[12] << 8) | p[13];
            seed += (p[14] << 8) | p[15];
            seed += (p[16] << 8) | p[17];
            seed += (p[18] << 8) | p[19];
            seed += 17 + ulen;
            return Cks(p, ihl0, ulen, seed) == 0;
        }

        /// <summary>模拟教师端解码：翻转 + Cb/Cr 反相。</summary>
        static Bitmap TeacherDecode(byte[] jpeg)
        {
            using (var ms = new MemoryStream(jpeg))
            using (var raw = new Bitmap(ms))
            {
                int w = raw.Width, h = raw.Height;
                var outBmp = new Bitmap(w, h, PixelFormat.Format24bppRgb);
                var rect = new Rectangle(0, 0, w, h);
                var sd = raw.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
                var dd = outBmp.LockBits(rect, ImageLockMode.WriteOnly, PixelFormat.Format24bppRgb);
                try
                {
                    int sb = Math.Abs(sd.Stride), db = Math.Abs(dd.Stride);
                    var srow = new byte[sb]; var drow = new byte[db];
                    for (int y = 0; y < h; y++)
                    {
                        System.Runtime.InteropServices.Marshal.Copy(IntPtr.Add(sd.Scan0, y * sd.Stride), srow, 0, sb);
                        for (int x = 0; x < w; x++)
                        {
                            int i = x * 3;
                            byte b = srow[i], g = srow[i + 1], r = srow[i + 2];
                            double Y = 0.299 * r + 0.587 * g + 0.114 * b;
                            double Cb = 255.0 - (-0.168736 * r - 0.331264 * g + 0.5 * b + 128.0);
                            double Cr = 255.0 - (0.5 * r - 0.418688 * g - 0.081312 * b + 128.0);
                            double R = Y + 1.402 * (Cr - 128.0);
                            double G = Y - 0.344136 * (Cb - 128.0) - 0.714136 * (Cr - 128.0);
                            double B = Y + 1.772 * (Cb - 128.0);
                            drow[i] = C(B); drow[i + 1] = C(G); drow[i + 2] = C(R);
                        }
                        System.Runtime.InteropServices.Marshal.Copy(drow, 0, IntPtr.Add(dd.Scan0, (h - 1 - y) * dd.Stride), db);
                    }
                }
                finally { raw.UnlockBits(sd); outBmp.UnlockBits(dd); }
                return outBmp;
            }
        }

        static byte C(double v) { return v < 0 ? (byte)0 : v > 255 ? (byte)255 : (byte)(v + 0.5); }

        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            string bin = args.Length > 0 ? args[0] : @"C:\replay\lant_packets.bin";
            string outDir = args.Length > 1 ? args[1] : @"C:\replay\out";
            Directory.CreateDirectory(outDir);

            var pkts = Load(bin);
            Console.WriteLine("载入 " + pkts.Count + " 个真实 LANT 包");

            var cfg = new ShieldConfig();
            var core = new PacketCore(cfg);
            core.SetMedia(new TopRedBottomBlue());

            var frames = new Dictionary<uint, byte[]>();
            var totals = new Dictionary<uint, uint>();
            int lenBad = 0, ipBad = 0, hdrBad = 0, rewritten = 0;

            foreach (var orig in pkts)
            {
                var buf = new byte[orig.Length + 64];
                Buffer.BlockCopy(orig, 0, buf, 0, orig.Length);
                var v = core.Process(buf, 0, orig.Length, true);

                int newTot = (buf[2] << 8) | buf[3];
                if (newTot != orig.Length) { lenBad++; continue; }
                if (v == Verdict.Drop) continue;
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
                    if (v == Verdict.Modified) rewritten++;

                    if (!frames.ContainsKey(h1.Seq)) frames[h1.Seq] = new byte[h1.Total];
                    Buffer.BlockCopy(buf, d1, frames[h1.Seq], (int)h1.Offset, (int)h1.FragLen);
                    totals[h1.Seq] = h1.Total;
                }
            }

            Console.WriteLine("[1] 报文层");
            Check(lenBad == 0, "包长零变化");
            Check(ipBad == 0, "IP/UDP 校验和全部正确");
            Check(hdrBad == 0, "LANT 头字段零改动");
            Check(rewritten > 300, "改写 " + rewritten + " 个分片");
            Check(core.StatErrors == 0, "编码零错误 " + core.LastError);

            Console.WriteLine("[2] 画面层（教师端视角解码）");
            int okFrames = 0, bad = 0;
            int sampled = 0;
            foreach (var kv in frames)
            {
                var j = kv.Value;
                try
                {
                    using (var bmp = TeacherDecode(j))
                    {
                        if (bmp.Width != 80 || bmp.Height != 60) { bad++; continue; }

                        // 统计上下两半的平均 RGB
                        double topR = 0, topB = 0, botR = 0, botB = 0;
                        int n = 0;
                        for (int y = 5; y < bmp.Height; y += 3)
                        {
                            for (int x = 5; x < bmp.Width; x += 3)
                            {
                                var c = bmp.GetPixel(x, y);
                                if (y < bmp.Height / 2) { topR += c.R; topB += c.B; }
                                else { botR += c.R; botB += c.B; }
                                n++;
                            }
                        }
                        int half = n / 2;
                        bool topIsRed = topR / half > topB / half + 30;
                        bool botIsBlue = botB / half > botR / half + 30;
                        if (topIsRed && botIsBlue) okFrames++;
                        else
                        {
                            bad++;
                            if (bad <= 3)
                                Console.WriteLine(string.Format(
                                    "    seq={0} 上半R/B={1:0}/{2:0} 下半R/B={3:0}/{4:0} → 方向或颜色错",
                                    kv.Key, topR / half, topB / half, botR / half, botB / half));
                        }

                        if (sampled < 2)
                        {
                            bmp.Save(Path.Combine(outDir, "teacher_view_" + kv.Key + ".png"), ImageFormat.Png);
                            sampled++;
                        }
                    }
                }
                catch (Exception ex)
                {
                    bad++;
                    if (bad <= 3) Console.WriteLine("    seq=" + kv.Key + " 解码失败 " + ex.Message);
                }
            }
            Check(bad == 0, string.Format(
                "{0} 帧教师端视角全部为「上红下蓝」（失败 {1}）", okFrames, bad));

            Console.WriteLine();
            Console.WriteLine(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
            Environment.Exit(_fail == 0 ? 0 : 1);
        }
    }
}
