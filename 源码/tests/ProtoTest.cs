using System;
using System.Drawing;
using System.IO;
using System.Linq;

namespace NcreShield
{
    static class ProtoTest
    {
        static int _fail;

        static void Check(bool cond, string what)
        {
            Console.WriteLine((cond ? "  PASS  " : "  FAIL  ") + what);
            if (!cond) _fail++;
        }

        static byte[] MakeSource(int w, int h, Color fill, string text)
        {
            using (var bmp = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format24bppRgb))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.Clear(fill);
                    using (var br = new SolidBrush(Color.FromArgb(200, 40, 40)))
                    using (var f = new Font("Arial", Math.Max(5f, h / 10f)))
                        g.DrawString(text, f, br, 1, 1);
                    using (var pen = new Pen(Color.FromArgb(60, 120, 200), 2))
                        g.DrawRectangle(pen, 2, 2, w - 5, h - 5);
                }
                return JpegCodec.Encode(bmp, 90);
            }
        }

        static bool IsDecodable(byte[] jpeg, out int w, out int h)
        {
            w = h = 0;
            try
            {
                using (var ms = new MemoryStream(jpeg))
                using (var bmp = new Bitmap(ms)) { w = bmp.Width; h = bmp.Height; return w > 0 && h > 0; }
            }
            catch { return false; }
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;

            Console.WriteLine("[1] 按实测帧长生成等长合法 JPEG");
            var sizes = new[] { 2086, 2388, 2007, 2089, 2038, 2036, 1983, 1979, 1963, 2001, 2003, 2147, 2150, 2120, 2145, 2403, 2142, 2144, 2077, 2044 };
            int okCount = 0;
            foreach (var target in sizes)
            {
                try
                {
                    var src = MakeSource(80, 60, Color.FromArgb(32, 34, 38), "Internal");
                    byte[] j;
                    using (var ms = new MemoryStream(src)) using (var img = Image.FromStream(ms))
                        j = JpegCodec.EncodeExact(img, 80, 60, target);
                    bool lenOk = j.Length == target;
                    bool soi = j.Length > 4 && j[0] == 0xFF && j[1] == 0xD8;
                    bool eoi = j.Length > 2 && j[j.Length - 2] == 0xFF && j[j.Length - 1] == 0xD9;
                    int w, h;
                    bool dec = IsDecodable(j, out w, out h);
                    if (!dec) { w = 0; h = 0; }
                    if (lenOk && soi && eoi && dec && w == 80 && h == 60) okCount++;
                    else Console.WriteLine("    size=" + target + " len=" + j.Length + " dec=" + dec + " " + w + "x" + h);
                }
                catch (Exception ex) { Console.WriteLine("    size=" + target + " EXCEPTION " + ex.Message); }
            }
            Check(okCount == sizes.Length, okCount + "/" + sizes.Length + " 帧长全部编出等长且可解码的 JPEG");

            Console.WriteLine("[2] 极端长度（实测最小帧 1963B，下面覆盖到 800B）");
            foreach (var target in new[] { 800, 900, 1200, 1500, 4000, 6000 })
            {
                try
                {
                    var src = MakeSource(80, 60, Color.Gray, "X");
                    byte[] j;
                    using (var ms = new MemoryStream(src)) using (var img = Image.FromStream(ms))
                        j = JpegCodec.EncodeExact(img, 80, 60, target);
                    int w, h;
                    bool dec = IsDecodable(j, out w, out h);
                    Check(j.Length == target && dec, "target=" + target + " -> " + j.Length + " 可解码=" + dec + " " + (dec ? w + "x" + h : ""));
                }
                catch (Exception ex) { Check(false, "target=" + target + " 异常 " + ex.Message); }
            }

            Console.WriteLine("[2b] 物理上装不下的长度必须报错而不是崩溃");
            foreach (var target in new[] { 512, 600 })
            {
                try
                {
                    var src = MakeSource(80, 60, Color.Gray, "X");
                    byte[] j;
                    using (var ms = new MemoryStream(src)) using (var img = Image.FromStream(ms))
                        j = JpegCodec.EncodeExact(img, 80, 60, target);
                    // 若某天真能压进去，也要求等长可解码
                    int w, h; bool dec = IsDecodable(j, out w, out h);
                    Check(j.Length == target && dec, "target=" + target + " 竟能编出 " + j.Length + "B，可解码=" + dec);
                }
                catch (InvalidOperationException)
                {
                    Check(true, "target=" + target + " 明确报错（JPEG 头表约 620B，物理下限）");
                }
                catch (Exception ex) { Check(false, "target=" + target + " 抛了意料外的异常 " + ex.GetType().Name); }
            }

            Console.WriteLine("[3] 分片序列能被教师端拼回整帧");
            foreach (var target in new[] { 2086, 2403, 1983 })
            {
                var src = MakeSource(80, 60, Color.FromArgb(20, 22, 26), "Desk");
                byte[] jpeg;
                using (var ms = new MemoryStream(src)) using (var img = Image.FromStream(ms))
                    jpeg = JpegCodec.EncodeExact(img, 80, 60, target);

                var tpl = new LantHeader
                {
                    Magic = System.Text.Encoding.ASCII.GetBytes("LANT"),
                    Version = new byte[] { 0, 0, 1, 0 },
                    Session = Enumerable.Range(0, 16).Select(i => (byte)(0xAA + i)).ToArray(),
                    SourceIp = new byte[] { 10, 130, 27, 53 },
                    Seq = 1400
                };
                var frags = LantBuilder.Build(tpl, jpeg);
                var rebuilt = new byte[target];
                int fragOk = 0;
                foreach (var pk in frags)
                {
                    uint bodyLen = BitConverter.ToUInt32(pk, 8);
                    uint tot = BitConverter.ToUInt32(pk, 36);
                    uint off = BitConverter.ToUInt32(pk, 40);
                    uint fl = BitConverter.ToUInt32(pk, 44);
                    bool hdrOk = pk[0] == 'L' && pk[1] == 'A' && pk[2] == 'N' && pk[3] == 'T'
                                 && bodyLen == 21 + fl && pk.Length == 49 + fl && off + fl <= tot;
                    Buffer.BlockCopy(pk, 48, rebuilt, (int)off, (int)fl);
                    if (hdrOk) fragOk++;
                }
                bool same = rebuilt.SequenceEqual(jpeg);
                int w, h2;
                bool rdec = IsDecodable(rebuilt, out w, out h2);
                Check(fragOk == frags.Count && same && rdec,
                    "target=" + target + " 分片 " + frags.Count + " 个，头字段全对，重组与原始逐字节一致");
            }

            Console.WriteLine("[4] 真实抓包帧的重组校验");
            if (args.Length > 0 && File.Exists(args[0]))
            {
                foreach (var f in Directory.GetFiles(args[0], "*.jpg"))
                {
                    var j = File.ReadAllBytes(f);
                    int w, h;
                    Check(IsDecodable(j, out w, out h), Path.GetFileName(f) + " " + j.Length + "B -> " + w + "x" + h);
                }
            }

            Console.WriteLine();
            Console.WriteLine(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
            Environment.Exit(_fail == 0 ? 0 : 1);
        }
    }
}
