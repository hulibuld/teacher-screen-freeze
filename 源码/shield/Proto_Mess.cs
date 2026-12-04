using System;

namespace NcreShield
{
    /// <summary>
    /// MESS 报文识别。
    ///
    /// MESS 是个信封，同一层里塞了十几种完全不同的业务：
    ///   +0x00  4  "MESS"
    ///   +0x04  4  sender_id
    ///   +0x08  4  接收者个数 n
    ///   +0x0C  4n 接收者 IP（网络序原样）
    ///   +0x0C+4n  payload
    ///
    /// payload 里的结构随业务变，判错会把 PID 当成别的字段读。
    /// 本类只做一件事：认出「教师让本机开始推连续画面」那一条。
    /// </summary>
    static class MessPacket
    {
        public const int HeaderPrefix = 12;

        /// <summary>定位 payload 起点。返回 -1 表示不是合法 MESS。</summary>
        public static int PayloadOffset(byte[] buf, int p, int len)
        {
            if (p < 0 || len < HeaderPrefix || p + HeaderPrefix > buf.Length) return -1;
            if (buf[p] != 'M' || buf[p + 1] != 'E' || buf[p + 2] != 'S' || buf[p + 3] != 'S') return -1;

            int rcpt = BitConverter.ToInt32(buf, p + 8);
            if (rcpt < 0 || rcpt > 64) return -1;
            int off = p + HeaderPrefix + rcpt * 4;
            if (off >= p + len) return -1;
            return off;
        }

        /// <summary>
        /// 是不是「启动远程观看」通知（feature type = 8）。
        ///
        /// payload 结构（实测 + 逆向对照）：
        ///   +0x00  4  payload 总长
        ///   +0x04  4  feature id      ← 8 表示启动连续桌面传输
        ///   +0x08  4  start flags     = 0x80000000
        ///   +0x0C  N  参数块（604 字节）
        ///
        /// 这是 4806/TCP 连续投屏的总开关：没有它，学生端根本不会启动编码器，
        /// 光连 TCP 也拿不到画面。拦住它比拦 TCP 干净得多。
        /// </summary>
        public static bool IsRemoteViewStart(byte[] buf, int p, int len)
        {
            int pay = PayloadOffset(buf, p, len);
            if (pay < 0 || pay + 12 > p + len) return false;

            uint totalLen = BitConverter.ToUInt32(buf, pay);
            uint feature = BitConverter.ToUInt32(buf, pay + 4);
            uint flags = BitConverter.ToUInt32(buf, pay + 8);

            if (feature != 8) return false;
            // 长度自校验，防止把别的业务的 8 误判进来
            if (totalLen < 12 || totalLen > 4096) return false;
            if (flags != 0x80000000 && flags != 0x90000000) return false;
            return true;
        }

        /// <summary>是不是「停止远程观看」通知（feature 翻回 0）。</summary>
        public static bool IsRemoteViewStop(byte[] buf, int p, int len)
        {
            int pay = PayloadOffset(buf, p, len);
            if (pay < 0 || pay + 12 > p + len) return false;
            uint feature = BitConverter.ToUInt32(buf, pay + 4);
            uint flags = BitConverter.ToUInt32(buf, pay + 8);
            return feature == 0 && flags == 0;
        }
    }
}
