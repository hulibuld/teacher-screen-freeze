using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;

namespace NcreShield
{
    /// <summary>画面素材来源。教师端看到的每一帧都从这里取。</summary>
    abstract class MediaSource : IDisposable
    {
        public abstract Bitmap Frame(int w, int h, DateTime now);
        public abstract string Describe();
        public virtual void Dispose() { }
    }

    /// <summary>一堆图片，按文件名排序循环。</summary>
    sealed class ImageSequence : MediaSource
    {
        readonly List<string> _files;
        readonly int _secondsPerImage;
        readonly Dictionary<string, Bitmap> _cache = new Dictionary<string, Bitmap>();
        int _idx;
        DateTime _lastSwitch = DateTime.MinValue;

        public static readonly string[] Exts = { ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff" };

        public ImageSequence(string dir, int secondsPerImage)
        {
            _secondsPerImage = Math.Max(1, secondsPerImage);
            _files = Directory.Exists(dir)
                ? Directory.GetFiles(dir)
                    .Where(f => Exts.Contains(Path.GetExtension(f).ToLowerInvariant()))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList()
                : new List<string>();
        }

        public int Count { get { return _files.Count; } }

        public override Bitmap Frame(int w, int h, DateTime now)
        {
            if (_files.Count == 0) return null;
            if (_lastSwitch == DateTime.MinValue) { _idx = 0; _lastSwitch = now; }
            else if ((now - _lastSwitch).TotalSeconds >= _secondsPerImage)
            {
                _idx = (_idx + 1) % _files.Count;
                _lastSwitch = now;
            }

            var path = _files[_idx];
            Bitmap src;
            if (!_cache.TryGetValue(path, out src))
            {
                try { src = JpegCodec.Load(path); }
                catch (Exception ex) { Log.Warn("图片读不了 " + Path.GetFileName(path) + "：" + ex.Message); return null; }
                if (_cache.Count > 4) { foreach (var b in _cache.Values) b.Dispose(); _cache.Clear(); }
                _cache[path] = src;
            }
            return JpegCodec.Resize(src, w, h);
        }

        public override string Describe() { return "图片 " + _files.Count + " 张，每张停留 " + _secondsPerImage + " 秒"; }

        public override void Dispose()
        {
            foreach (var b in _cache.Values) { try { b.Dispose(); } catch { } }
            _cache.Clear();
        }
    }

    /// <summary>素材缺失时的兜底画面。</summary>
    sealed class PlaceholderSource : MediaSource
    {
        public override Bitmap Frame(int w, int h, DateTime now)
        {
            var bmp = new Bitmap(w, h, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.FromArgb(24, 24, 26));
                using (var br = new SolidBrush(Color.FromArgb(110, 110, 118)))
                using (var f = new Font("Microsoft YaHei", Math.Max(6f, h / 7f)))
                {
                    var s = "桌面";
                    var sz = g.MeasureString(s, f);
                    g.DrawString(s, f, br, (w - sz.Width) / 2, (h - sz.Height) / 2);
                }
            }
            return bmp;
        }
        public override string Describe() { return "占位图（画面文件夹里没有可用素材）"; }
    }
}
