using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

namespace NcreShield
{
    /// <summary>
    /// 把任意图片编码成"指定字节数"的合法 JPEG。
    /// 教师端按 tot 字段拼帧，长度必须严格等于原帧长度，否则拼出来是坏图。
    /// 策略：二分搜质量参数逼近目标长度；仍不足则插 COM 段补齐（COM 段在 EOI 之前，解码器会跳过）。
    /// </summary>
    static class JpegCodec
    {
        static readonly ImageCodecInfo JpegEncoder = FindJpegEncoder();

        static ImageCodecInfo FindJpegEncoder()
        {
            foreach (var c in ImageCodecInfo.GetImageEncoders())
                if (c.FormatID == ImageFormat.Jpeg.Guid) return c;
            throw new InvalidOperationException("找不到 JPEG 编码器");
        }

        public static byte[] Encode(Bitmap bmp, int quality)
        {
            var ps = new EncoderParameters(1);
            ps.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
            using (var ms = new MemoryStream())
            {
                bmp.Save(ms, JpegEncoder, ps);
                return ms.ToArray();
            }
        }

        /// <summary>缩放到 w×h，返回新位图（调用方负责 Dispose）。</summary>
        public static Bitmap Resize(Image src, int w, int h)
        {
            var dst = new Bitmap(w, h, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(dst))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.DrawImage(src, new Rectangle(0, 0, w, h), 0, 0, src.Width, src.Height, GraphicsUnit.Pixel);
            }
            return dst;
        }

        /// <summary>
        /// 编码成恰好 target 字节的 JPEG。target 来自原帧的 tot 字段。
        /// </summary>
        public static byte[] EncodeExact(Image src, int w, int h, int target)
        {
            if (target < 512) throw new ArgumentOutOfRangeException("target", "目标长度过小：" + target);

            using (var bmp = Resize(src, w, h))
            {
                // 从高到低找第一个不超过 target 的质量
                byte[] best = null;
                int lo = 1, hi = 100;
                // 先看 q=100 是否已超
                var q100 = Encode(bmp, 100);
                if (q100.Length <= target)
                {
                    best = q100;
                }
                else
                {
                    // 二分：找满足 len<=target 的最大质量
                    while (lo < hi)
                    {
                        int mid = (lo + hi + 1) / 2;
                        var t = Encode(bmp, mid);
                        if (t.Length <= target) { lo = mid; best = t; }
                        else hi = mid - 1;
                    }
                    if (best == null) best = Encode(bmp, 1); // 极端：即使 q=1 也超
                }

                if (best.Length > target)
                {
                    // q=1 仍超（target 极小）→ 逐级缩小尺寸
                    for (int shrink = 90; shrink >= 10; shrink -= 10)
                    {
                        int nw = Math.Max(8, w * shrink / 100), nh = Math.Max(6, h * shrink / 100);
                        using (var small = Resize(bmp, nw, nh))
                        {
                            var t = Encode(small, 60);
                            if (t.Length <= target) return PadTo(t, target);
                        }
                    }
                    // 最后一招：8x6 纯色方块，任何 JPEG 编码器都在 400 字节内
                    using (var tiny = new Bitmap(8, 6, PixelFormat.Format24bppRgb))
                    {
                        using (var g = Graphics.FromImage(tiny)) g.Clear(Color.FromArgb(32, 34, 38));
                        var t = Encode(tiny, 50);
                        if (t.Length <= target) return PadTo(t, target);
                    }
                    throw new InvalidOperationException("无法把画面压到 " + target + " 字节");
                }

                return PadTo(best, target);
            }
        }

        /// <summary>
        /// 用 COM 段把 JPEG 填到精确长度。
        /// 结构：SOI ... FFFE len payload ... EOI
        /// COM 段解码器一律跳过，不影响画面。
        /// </summary>
        static byte[] PadTo(byte[] jpeg, int target)
        {
            if (jpeg.Length == target) return jpeg;
            if (jpeg.Length > target) throw new InvalidOperationException("JPEG 已超出目标长度");

            int need = target - jpeg.Length;
            int eoiPos = jpeg.Length - 2;
            if (eoiPos < 2 || jpeg[eoiPos] != 0xFF || jpeg[eoiPos + 1] != 0xD9)
                throw new InvalidOperationException("JPEG 尾部不是 EOI，无法安全填充");

            var outp = new byte[target];
            Buffer.BlockCopy(jpeg, 0, outp, 0, eoiPos);
            int p = eoiPos;

            if (need >= 4)
            {
                int payload = need - 4;          // FFFE(2) + len(2) + payload
                // 单段最长 65533，超了要拆多段
                while (payload > 65000)
                {
                    outp[p++] = 0xFF; outp[p++] = 0xFE;
                    int seg = 65000;
                    int segLen = seg + 2;
                    outp[p++] = (byte)(segLen >> 8); outp[p++] = (byte)segLen;
                    for (int i = 0; i < seg; i++) outp[p++] = 0;
                    payload -= (seg + 4);
                }
                if (payload >= 0)
                {
                    outp[p++] = 0xFF; outp[p++] = 0xFE;
                    int segLen = payload + 2;
                    outp[p++] = (byte)(segLen >> 8); outp[p++] = (byte)segLen;
                    for (int i = 0; i < payload; i++) outp[p++] = 0;
                }
            }
            else if (need > 0)
            {
                // 差 1~3 字节：塞不进 COM 段，只能在 EOI 后补零（主流解码器容忍）
                for (int i = 0; i < need; i++) outp[p++] = 0;
            }

            outp[p++] = 0xFF; outp[p++] = 0xD9;
            if (p != target) throw new InvalidOperationException("填充长度计算错误 " + p + " != " + target);
            return outp;
        }

        /// <summary>读图片文件，安全解码（不锁文件）。</summary>
        public static Bitmap Load(string path)
        {
            var bytes = File.ReadAllBytes(path);
            using (var ms = new MemoryStream(bytes))
                return new Bitmap(ms);
        }
    }
}
