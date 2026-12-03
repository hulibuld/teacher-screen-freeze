using System;
using System.Collections.Generic;
using System.Threading;

namespace NcreShield
{
    /// <summary>
    /// 固定的单线程 STA 执行器。
    ///
    /// 为什么必须有它：Windows 防火墙的 COM 接口（HNetCfg.FwPolicy2）在 MTA 线程上
    /// 调 Rules.Add 会抛「数据无效 0x8007000D」，在 STA 线程上才正常。
    /// .NET 里每 new Thread() 默认是 MTA，所以不能临时开线程，
    /// 必须养一个常驻 STA 线程，所有防火墙操作都排队丢进去执行。
    ///
    /// 同时它负责超时：调用方最多等 ms 毫秒，等不到就返回失败，
    /// 卡住的那个操作留在后台线程里自生自灭，界面不会被拖死。
    /// </summary>
    sealed class StaRunner : IDisposable
    {
        static StaRunner _instance;
        static readonly object _gate = new object();

        public static StaRunner Instance
        {
            get
            {
                lock (_gate)
                {
                    if (_instance == null) _instance = new StaRunner();
                    return _instance;
                }
            }
        }

        readonly Thread _thread;
        readonly Queue<Work> _queue = new Queue<Work>();
        readonly object _q = new object();
        volatile bool _stop;

        sealed class Work
        {
            public Action Body;
            public ManualResetEvent Done;
            public Exception Error;
        }

        StaRunner()
        {
            _thread = new Thread(Pump) { IsBackground = true, Name = "fw-sta" };
            _thread.SetApartmentState(ApartmentState.STA);
            _thread.Start();
        }

        void Pump()
        {
            while (!_stop)
            {
                Work w = null;
                lock (_q)
                {
                    if (_queue.Count > 0) w = _queue.Dequeue();
                }
                if (w == null) { Thread.Sleep(10); continue; }
                try { w.Body(); }
                catch (Exception ex) { w.Error = ex; }
                finally { try { w.Done.Set(); } catch { } }
            }
        }

        /// <summary>在 STA 线程上执行，最多等 ms。返回 false 表示超时或异常。</summary>
        public bool Run(Action body, int ms, out Exception error)
        {
            error = null;
            var w = new Work { Body = body, Done = new ManualResetEvent(false) };
            lock (_q) { _queue.Enqueue(w); }
            if (!w.Done.WaitOne(ms))
            {
                error = new TimeoutException("防火墙操作超时（" + ms + " 毫秒）");
                return false;
            }
            error = w.Error;
            return w.Error == null;
        }

        public bool Run(Action body, int ms) { Exception e; return Run(body, ms, out e); }

        public bool Run<T>(Func<T> body, int ms, out T value, out Exception error)
        {
            T v = default(T);
            Exception err = null;
            bool ok = Run(() => { v = body(); }, ms, out err);
            value = v;
            error = err;
            return ok;
        }

        public void Dispose() { _stop = true; }
    }
}
