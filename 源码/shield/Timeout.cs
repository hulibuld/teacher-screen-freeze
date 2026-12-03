using System;
using System.Threading;

namespace NcreShield
{
    /// <summary>
    /// 带超时地执行一段阻塞调用。
    /// 用于防火墙 COM / netsh —— 这两者在服务会话或异常环境下可能永久挂起，
    /// 绝不能让它把主程序的界面线程拖死。
    /// </summary>
    static class Timeout
    {
        /// <summary>在后台线程执行 fn，最多等 ms 毫秒。超时返回 false，不抛异常。</summary>
        public static bool Run(Action fn, int ms, out Exception error)
        {
            error = null;
            Exception captured = null;
            var t = new Thread(() =>
            {
                try { fn(); }
                catch (Exception ex) { captured = ex; }
            });
            t.IsBackground = true;
            t.Start();
            bool done = t.Join(ms);
            error = captured;
            return done && captured == null;
        }

        public static bool Run(Action fn, int ms)
        {
            Exception e;
            return Run(fn, ms, out e);
        }

        /// <summary>带返回值版本。</summary>
        public static bool Run<T>(Func<T> fn, int ms, out T value, out Exception error)
        {
            T v = default(T);
            Exception captured = null;
            var t = new Thread(() =>
            {
                try { v = fn(); }
                catch (Exception ex) { captured = ex; }
            });
            t.IsBackground = true;
            t.Start();
            bool done = t.Join(ms);
            value = v;
            error = captured;
            return done && captured == null;
        }
    }
}
