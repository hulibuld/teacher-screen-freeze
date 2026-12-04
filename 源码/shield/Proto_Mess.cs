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

namespace NcreShield
{
    /// <summary>
    /// COMD 命令事务（线上字节 "DMOC"）。
    ///
    /// 教师端的「锁屏、关机、重启、远程运行、结束进程、打开网址、退出学生端」
    /// 全部走这一种报文。识别结构就能逐条挑掉，不用把整个端口封死。
    ///
    /// 结构（对照逆向结论与实际报文核对过）：
    ///   +0x00  4   "DMOC"          线上字节，代码里常写成 COMD（大小端反的）
    ///   +0x04  4   version = 0x00010000
    ///   +0x08  4   总长 - 28
    ///   +0x0C  16  事务 GUID（接收端不校验）
    ///   +0x1C  4   事务超时，典型 20000
    ///   +0x20  4   发送者 IP
    ///   +0x24  4   payload 长度
    ///   +0x28  4   payload 长度（重复一次）
    ///   +0x2C  4   category
    ///   +0x30  4   flags
    ///   +0x34  4   cmdId
    ///   +0x38  ... 参数
    ///
    /// cmdId（低位与 0x10000000 强制位分离后）：
    ///   0x02 关闭所有程序   0x05 改显示名     0x06 黑屏锁键鼠
    ///   0x0A 锁屏开关       0x0B 解锁密码     0x0F 远程运行
    ///   0x12 结束远程进程   0x13 重启         0x14 关机
    ///   0x15 退出学生端     0x18 打开网址
    /// </summary>
    static class ComdPacket
    {
        public const int MinLen = 0x38;

        /// <summary>是不是 COMD 命令事务。</summary>
        public static bool IsCommand(byte[] buf, int p, int len)
        {
            if (p < 0 || len < MinLen || p + MinLen > buf.Length) return false;
            return buf[p] == 'D' && buf[p + 1] == 'M' && buf[p + 2] == 'O' && buf[p + 3] == 'C';
        }

        /// <summary>
        /// 取 cmdId。返回 -1 表示结构不合法。
        /// 这个值就是教师端要学生端干的事，是判断「该不该拦」的唯一依据。
        /// </summary>
        public static int CommandId(byte[] buf, int p, int len)
        {
            if (!IsCommand(buf, p, len)) return -1;

            uint version = BitConverter.ToUInt32(buf, p + 4);
            if (version != 0x00010000) return -1;

            uint bodyLen = BitConverter.ToUInt32(buf, p + 8);
            // 总长 - 28 应当等于 bodyLen；给一字节余量，避免个别版本差一拍就全放行
            if (bodyLen == 0 || bodyLen > len - 28 + 1) return -1;

            uint payA = BitConverter.ToUInt32(buf, p + 0x24);
            uint payB = BitConverter.ToUInt32(buf, p + 0x28);
            if (payA != payB) return -1;
            if (payA > len) return -1;

            int cmd = (int)(BitConverter.ToUInt32(buf, p + 0x34) & 0x0FFFFFFF);
            return cmd < 0 || cmd > 0xFF ? -1 : cmd;
        }

        /// <summary>是否属于「拿走本机控制权」那一类，默认要拦。</summary>
        public static bool IsDestructive(int cmd)
        {
            switch (cmd)
            {
                case 0x02:   // 关闭所有程序
                case 0x06:   // 黑屏锁键鼠
                case 0x0A:   // 锁屏
                case 0x0B:   // 改密码
                case 0x0F:   // 远程运行
                case 0x12:   // 结束进程
                case 0x13:   // 重启
                case 0x14:   // 关机
                case 0x15:   // 退出学生端
                case 0x18:   // 打开网址
                    return true;
                default:
                    // 0x05 改显示名之类不影响使用，放行
                    return false;
            }
        }
    }
}
