using System;
using System.Drawing;
using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace NcreShield
{
    /// <summary>
    /// 视频循环播放。用 WPF MediaPlayer 逐帧取画面（走 Windows 自带 Media Foundation，不用装解码器）。
    /// 必须在 STA 线程创建。
    /// </summary>
    sealed class VideoSource : MediaSource
    {
        readonly string _path;
        readonly MediaPlayer _player;
        readonly DrawingVisual _visual;
        readonly double _durationSec;
        DateTime _startWall = DateTime.MinValue;
        readonly bool _ready;
        bool _warned;

        public VideoSource(string path)
        {
            _path = path;
            _player = new MediaPlayer { Volume = 0, ScrubbingEnabled = true };
            _player.Open(new Uri(path));
            _player.Play();
            _player.Pause();
            for (int i = 0; i < 120 && !_player.NaturalDuration.HasTimeSpan; i++) System.Threading.Thread.Sleep(25);
            if (_player.NaturalDuration.HasTimeSpan) _durationSec = _player.NaturalDuration.TimeSpan.TotalSeconds;
            _ready = _durationSec > 0.1;
            _visual = new DrawingVisual();
        }

        public bool Ready { get { return _ready; } }

        public override Bitmap Frame(int w, int h, DateTime now)
        {
            if (!_ready) return null;
            if (_startWall == DateTime.MinValue) _startWall = now;
            double t = (now - _startWall).TotalSeconds % _durationSec;
            try
            {
                _player.Position = TimeSpan.FromSeconds(t);
                System.Threading.Thread.Sleep(15);   // 给解码器出一帧的时间
                int vw = _player.NaturalVideoWidth, vh = _player.NaturalVideoHeight;
                if (vw <= 0 || vh <= 0) return null;
                using (var dc = _visual.RenderOpen())
                    dc.DrawVideo(_player, new System.Windows.Rect(0, 0, vw, vh));
                var rtb = new RenderTargetBitmap(vw, vh, 96, 96, PixelFormats.Pbgra32);
                rtb.Render(_visual);
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(rtb));
                using (var ms = new MemoryStream())
                {
                    enc.Save(ms);
                    ms.Position = 0;
                    using (var raw = new Bitmap(ms))
                        return JpegCodec.Resize(raw, w, h);
                }
            }
            catch (Exception ex)
            {
                if (!_warned) { Log.Warn("视频取帧失败：" + ex.Message); _warned = true; }
                return null;
            }
        }

        public override string Describe()
        {
            return "视频 " + Path.GetFileName(_path) + "（" + _durationSec.ToString("0.0") + " 秒，循环播放）";
        }

        public override void Dispose()
        {
            try { _player.Stop(); _player.Close(); } catch { }
        }
    }
}
