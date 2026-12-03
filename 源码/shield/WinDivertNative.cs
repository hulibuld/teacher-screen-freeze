using System;
using System.Runtime.InteropServices;

namespace NcreShield
{
    /// <summary>
    /// WinDivert 2.2 的最小 P/Invoke 面（NETWORK 层）。
   ///
    /// WINDIVERT_ADDRESS 在 x64 上的实际布局（共 80 字节）：
    ///   +0   int64   Timestamp
    ///   +8   uint8   Layer
    ///   +9   uint8   Event
    ///   +10  位域    bit0 Sniffed / bit1 Outbound / bit2 Loopback / bit3 Impostor
    ///                bit4 IPv6 / bit5 IPChecksum / bit6 TCPChecksum / bit7 UDPChecksum
    ///   +11  uint8   Reserved1
    ///   +12  uint32  Reserved2
    ///   +16  union   64 字节（Network/Flow/Socket/Reflect）
    /// 这里全部按偏移读写，避免 C# 位域跨编译器差异。
    /// </summary>
    sealed class WinDivertHandle : IDisposable
    {
        public const int LayerNetwork = 0;

        const int AddrSize = 80;
        const int OffLayer = 8;
        const int OffEvent = 9;
        const int OffFlags = 10;
        const byte FlagOutbound = 0x02;
        const int MaxPacket = 65535;

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        static extern IntPtr WinDivertOpen([MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);
        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        static extern bool WinDivertRecv(IntPtr h, byte[] pPacket, uint packetLen, out uint pRecvLen, IntPtr pAddr);
        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        static extern bool WinDivertSend(IntPtr h, byte[] pPacket, uint packetLen, out uint pSendLen, IntPtr pAddr);
        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        static extern bool WinDivertClose(IntPtr h);
        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        static extern uint WinDivertGetParam(IntPtr h, int param);

        IntPtr _h = IntPtr.Zero;
        readonly byte[] _pkt = new byte[MaxPacket];
        IntPtr _addr = IntPtr.Zero;

        public bool IsOpen { get { return _h != IntPtr.Zero; } }
        public string DriverVersion { get; private set; }

        public static WinDivertHandle Open(string filter)
        {
            var w = new WinDivertHandle();
            w._addr = Marshal.AllocHGlobal(AddrSize);
            for (int i = 0; i < AddrSize; i++) Marshal.WriteByte(w._addr, i, 0);
            w._h = WinDivertOpen(filter, LayerNetwork, 0, 0);
            int err = Marshal.GetLastWin32Error();
            if (w._h == IntPtr.Zero || w._h.ToInt64() == -1)
            {
                w._h = IntPtr.Zero;
                w.ReleaseAddr();
                throw new WinDivertException(err);
            }
            try
            {
                w.DriverVersion = WinDivertGetParam(w._h, 3) + "." + WinDivertGetParam(w._h, 4);
            }
            catch { w.DriverVersion = "?"; }
            return w;
        }

        public bool Receive(out int len, out bool outbound, out int layer)
        {
            len = 0; outbound = false; layer = 0;
            uint recvLen;
            if (!WinDivertRecv(_h, _pkt, MaxPacket, out recvLen, _addr)) return false;
            len = (int)recvLen;
            layer = Marshal.ReadByte(_addr, OffLayer);
            outbound = (Marshal.ReadByte(_addr, OffFlags) & FlagOutbound) != 0;
            return true;
        }

        public byte[] Packet { get { return _pkt; } }

        public bool Send(int len, bool outbound)
        {
            Marshal.WriteByte(_addr, OffEvent, 0);
            byte f = Marshal.ReadByte(_addr, OffFlags);
            if (outbound) f |= FlagOutbound; else f &= unchecked((byte)~FlagOutbound);
            Marshal.WriteByte(_addr, OffFlags, f);
            uint sent;
            return WinDivertSend(_h, _pkt, (uint)len, out sent, _addr);
        }

        void ReleaseAddr()
        {
            if (_addr != IntPtr.Zero) { Marshal.FreeHGlobal(_addr); _addr = IntPtr.Zero; }
        }

        public void Dispose()
        {
            if (_h != IntPtr.Zero) { WinDivertClose(_h); _h = IntPtr.Zero; }
            ReleaseAddr();
        }
    }

    sealed class WinDivertException : Exception
    {
        public int Code { get; private set; }
        public WinDivertException(int code)
            : base("WinDivert 启动失败（错误 " + code + "）：" + Explain(code))
        { Code = code; }

        public static string Explain(int err)
        {
            switch (err)
            {
                case 2: return "找不到 WinDivert.dll，请确认和本程序放在同一目录";
                case 5: return "权限不足，请以管理员身份运行";
                case 577: return "WinDivert64.sys 数字签名验证未通过";
                case 1058: return "Windows 服务被禁用，无法加载网络过滤驱动";
                case 1275: return "驱动程序被系统或安全软件阻止加载；请把 WinDivert64.sys 加入安全软件白名单";
                case 8: return "内存不足";
                case 87: return "过滤表达式写错";
                default: return "未知原因";
            }
        }
    }

    /// <summary>IPv4/UDP 头读写与校验和计算。</summary>
    static class Ip4
    {
        /// <summary>返回 IP 头在包内的起始偏移；不是 IPv4 返回 -1。</summary>
        public static int IpOffset(byte[] p, int len)
        {
            if (len < 20) return -1;
            if ((p[0] >> 4) == 4) return 0;                                  // 已剥掉二层头
            if (len > 34 && p[12] == 0x08 && p[13] == 0x00) return 14;        // 以太网 II
            if (len > 38 && p[12] == 0x81 && p[13] == 0x00) return 18;        // 802.1Q
            return -1;
        }

        public static int Ihl(int ip, byte[] p) { return (p[ip] & 0x0F) * 4; }
        public static int Proto(int ip, byte[] p) { return p[ip + 9]; }
        public static bool IsUdp(int ip, byte[] p) { return p[ip + 9] == 17; }
        public static int SrcInt(byte[] p, int ip) { return BitConverter.ToInt32(p, ip + 12); }
        public static int DstInt(byte[] p, int ip) { return BitConverter.ToInt32(p, ip + 16); }
        public static int TotalLen(int ip, byte[] p) { return (p[ip + 2] << 8) | p[ip + 3]; }
        public static int SrcPort(byte[] p, int udp) { return (p[udp] << 8) | p[udp + 1]; }
        public static int DstPort(byte[] p, int udp) { return (p[udp + 2] << 8) | p[udp + 3]; }
        public static int UdpLen(byte[] p, int udp) { return (p[udp + 4] << 8) | p[udp + 5]; }

        public static ushort Checksum(byte[] p, int off, int len, long seed)
        {
            long sum = seed;
            for (int i = off; i < off + len; i += 2)
            {
                int w = (p[i] << 8) | (i + 1 < off + len ? p[i + 1] : 0);
                sum += w;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)(~sum & 0xFFFF);
        }

        public static void FixIp(byte[] p, int ip)
        {
            p[ip + 10] = 0; p[ip + 11] = 0;
            ushort c = Checksum(p, ip, Ihl(ip, p), 0);
            p[ip + 10] = (byte)(c >> 8); p[ip + 11] = (byte)c;
        }

        public static void FixUdp(byte[] p, int ip)
        {
            int udp = ip + Ihl(ip, p);
            int ulen = UdpLen(p, udp);
            p[udp + 6] = 0; p[udp + 7] = 0;
            long seed = 0;
            seed += (p[ip + 12] << 8) | p[ip + 13];
            seed += (p[ip + 14] << 8) | p[ip + 15];
            seed += (p[ip + 16] << 8) | p[ip + 17];
            seed += (p[ip + 18] << 8) | p[ip + 19];
            seed += 17;
            seed += ulen;
            ushort c = Checksum(p, udp, ulen, seed);
            if (c == 0) c = 0xFFFF;
            p[udp + 6] = (byte)(c >> 8); p[udp + 7] = (byte)c;
        }
    }
}
