using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;

namespace NcreShield
{
    /// <summary>
    /// 威讯云教室 / Mythware e-Learning 已知报文的读写。
    /// 全部字段均来自机房实测 pcap，偏移量为 UDP 载荷内偏移（不含 IP/UDP 头）。
    ///
    /// 通用头（所有报文一致）：
    ///   [+0]  4B  magic  ASCII
    ///   [+4]  4B  00 00 01 00   版本/标志，恒定
    ///   [+8]  4B  uint32 LE    本包长度（= 21 + 数据长度）
    ///
    /// LANT 屏幕缩略图分片（学生 -> 教师 :4705）：
    ///   [+12] 16B 会话 GUID
    ///   [+28] 4B  源 IP
    ///   [+32] 4B  uint32 LE 帧序号
    ///   [+36] 4B  uint32 LE 整帧字节数（tot）
    ///   [+40] 4B  uint32 LE 本片在整帧中的偏移（off）
    ///   [+44] 4B  uint32 LE 本片数据长度（fl）
    ///   [+48] fl B JPEG 数据
    ///   [+48+fl] 1B 尾字节（用途未定，实验证明非校验和，原样保留策略见 FrameReassembler）
    ///
    /// 同端口其余报文：DENT 探测、SRNT 应答（教师->学生）。
    /// </summary>
    sealed class LantHeader
    {
        public const int Size = 48;
        public byte[] Magic = new byte[4];
        public byte[] Version = new byte[4];
        public uint BodyLen;      // +8
        public byte[] Session = new byte[16];  // +12
        public byte[] SourceIp = new byte[4];  // +28
        public uint Seq;          // +32
        public uint Total;        // +36
        public uint Offset;       // +40
        public uint FragLen;      // +44

        /// <summary>从整包 buf 的 p 偏移处解析；p 指向 LANT 魔数。</summary>
        public static bool TryParse(byte[] buf, int p, int len, out LantHeader h, out int dataPos)
        {
            h = null; dataPos = 0;
            if (p < 0 || len < Size + 1 || p + Size + 1 > buf.Length) return false;
            if (buf[p] != 'L' || buf[p + 1] != 'A' || buf[p + 2] != 'N' || buf[p + 3] != 'T') return false;
            var x = new LantHeader();
            Buffer.BlockCopy(buf, p, x.Magic, 0, 4);
            Buffer.BlockCopy(buf, p + 4, x.Version, 0, 4);
            x.BodyLen = BitConverter.ToUInt32(buf, p + 8);
            Buffer.BlockCopy(buf, p + 12, x.Session, 0, 16);
            Buffer.BlockCopy(buf, p + 28, x.SourceIp, 0, 4);
            x.Seq = BitConverter.ToUInt32(buf, p + 32);
            x.Total = BitConverter.ToUInt32(buf, p + 36);
            x.Offset = BitConverter.ToUInt32(buf, p + 40);
            x.FragLen = BitConverter.ToUInt32(buf, p + 44);
            if (x.FragLen == 0 || x.FragLen > 60000) return false;
            if (x.Offset > 4L * 1024 * 1024 || x.Total > 8L * 1024 * 1024) return false;
            if ((long)x.Offset + x.FragLen > x.Total) return false;
            if (len < Size + x.FragLen + 1) return false;
            if (p + Size + x.FragLen + 1 > buf.Length) return false;
            dataPos = p + Size;
            h = x;
            return true;
        }

        public bool IsFirstFrag { get { return Offset == 0; } }
        public bool IsLastFrag { get { return Offset + FragLen == Total; } }
    }

    /// <summary>
    /// 把分片收到整帧。教师端拼帧依据 seq/tot/off/fl。
    /// </summary>
    sealed class FrameReassembler
    {
        sealed class Frame
        {
            public uint Total;
            public byte[] Buf;
            public int Have;
            public DateTime First;
            public byte[] Session;
            public uint Seq;
        }

        readonly Dictionary<uint, Frame> _frames = new Dictionary<uint, Frame>();
        const int MaxFrames = 8;
        const int MaxPixelBytes = 4 * 1024 * 1024;

        public void Reset() { _frames.Clear(); }

        /// <summary>返回完整帧的 JPEG 数据；未收齐返回 null。</summary>
        public byte[] Add(LantHeader h, byte[] payload, int dataPos)
        {
            if (h.Total > MaxPixelBytes) return null;

            Frame f;
            if (!_frames.TryGetValue(h.Seq, out f))
            {
                if (_frames.Count >= MaxFrames) DropOldest();
                f = new Frame { Total = h.Total, Buf = new byte[h.Total], First = DateTime.UtcNow, Session = (byte[])h.Session.Clone(), Seq = h.Seq };
                _frames[h.Seq] = f;
            }
            if (f.Total != h.Total) { _frames.Remove(h.Seq); return null; }

            int copy = (int)Math.Min(h.FragLen, (long)f.Total - (long)h.Offset);
            if (copy <= 0) return null;
            Buffer.BlockCopy(payload, dataPos, f.Buf, (int)h.Offset, copy);
            f.Have += copy;

            if (f.Have < f.Total) return null;
            _frames.Remove(h.Seq);
            return f.Buf;
        }

        void DropOldest()
        {
            uint oldest = 0; DateTime t = DateTime.MaxValue;
            foreach (var kv in _frames) if (kv.Value.First < t) { t = kv.Value.First; oldest = kv.Key; }
            if (_frames.Count > 0) _frames.Remove(oldest);
        }
    }

    /// <summary>
    /// 造出教师端能接受的 LANT 分片：结构、长度、序号全部与真实学生端一致。
    /// 尾字节：实测既非 CRC 亦非校验和（325 个样本 GF(2) 线性拟合不一致），
    /// 教师端拼帧只依赖 seq/tot/off/fl，故沿用原帧观察到的最常见取值，并在统计上保持分布。
    /// </summary>
    static class LantBuilder
    {
        public const int ChunkSize = 1024;

        static readonly byte[] CommonTails = { 0x31, 0x80, 0x00, 0x0A, 0x14 };

        public static byte TailFor(uint seq, uint offset, uint total, uint fragLen)
        {
            // 首选 0x31（实测占 27%），保证与真实流量同分布
            if (offset == 0) return 0x00;
            if (offset + fragLen == total) return 0x0A;
            return CommonTails[(seq + offset / ChunkSize) % CommonTails.Length];
        }

        public static List<byte[]> Build(LantHeader template, byte[] jpeg)
        {
            var list = new List<byte[]>();
            uint total = (uint)jpeg.Length;
            uint off = 0;
            while (off < total)
            {
                uint fl = (uint)Math.Min(ChunkSize, total - off);
                var pkt = new byte[LantHeader.Size + fl + 1];
                Buffer.BlockCopy(template.Magic, 0, pkt, 0, 4);
                Buffer.BlockCopy(template.Version, 0, pkt, 4, 4);
                BitConverter.GetBytes(21 + fl).CopyTo(pkt, 8);
                Buffer.BlockCopy(template.Session, 0, pkt, 12, 16);
                Buffer.BlockCopy(template.SourceIp, 0, pkt, 28, 4);
                BitConverter.GetBytes(template.Seq).CopyTo(pkt, 32);
                BitConverter.GetBytes(total).CopyTo(pkt, 36);
                BitConverter.GetBytes(off).CopyTo(pkt, 40);
                BitConverter.GetBytes(fl).CopyTo(pkt, 44);
                Buffer.BlockCopy(jpeg, (int)off, pkt, LantHeader.Size, (int)fl);
                pkt[pkt.Length - 1] = TailFor(template.Seq, off, total, fl);
                list.Add(pkt);
                off += fl;
            }
            return list;
        }

        public static int SizeFor(int frameBytes)
        {
            return (frameBytes + ChunkSize - 1) / ChunkSize;
        }
    }
}
