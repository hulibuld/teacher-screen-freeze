using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace NcreShield
{
    /// <summary>
    /// 防火墙模式的规则内容校验。
    /// 用 netsh 把规则导成 Unicode 文本再解析，避开控制台编码问题。
    /// </summary>
    static class FwTest
    {
        static int _fail;
        static readonly string LogPath = @"\\Mac\Home\ncre_vm\fwtest.log";

        static void W(string s) { try { File.AppendAllText(LogPath, s + "\r\n", Encoding.UTF8); } catch { } }
        static void Check(bool c, string what) { W((c ? "  PASS  " : "  FAIL  ") + what); if (!c) _fail++; }

        /// <summary>在防火墙规则注册表里按规则名找原文。</summary>
        static string RegFind(string name)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"))
                {
                    if (k == null) return null;
                    foreach (var vn in k.GetValueNames())
                    {
                        var s = k.GetValue(vn) as string;
                        if (s != null && s.Contains("Name=" + name)) return "{" + vn + "} " + s;
                    }
                }
            }
            catch { }
            return null;
        }

        [STAThread]
        static void Main()
        {
            try { File.WriteAllText(LogPath, "", Encoding.UTF8); } catch { }
            try { Run(); }
            catch (Exception ex) { W("EXCEPTION " + ex.GetType().Name + ": " + ex.Message); _fail++; }
            W("");
            W(_fail == 0 ? "==== 全部通过 ====" : ("==== " + _fail + " 项失败 ===="));
        }

        static void Run()
        {
            W("防火墙规则校验");

            W("[0] 探测防火墙接口可用性");
            {
                bool comOk = Timeout.Run(() =>
                {
                    var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                    dynamic p = Activator.CreateInstance(t);
                    int c = p.Rules.Count;
                    if (c < 0) throw new Exception("bad");
                    System.Runtime.InteropServices.Marshal.ReleaseComObject(p);
                }, 4000);
                W("    COM 规则集合读取：" + (comOk ? "可用" : "不可用/超时"));
            }

            W("[1] 清理");
            W("    调 Remove");
            FirewallMode.Remove(W);
            W("    查残留");
            var left = FirewallMode.ActiveRules();
            W("    残留 " + left.Count + " 条");
            Check(left.Count == 0, "起始无残留");

            W("[2] 探测课堂软件");
            var progs = FirewallMode.DetectPrograms();
            W("    找到 " + progs.Count + " 个（本机没装威讯，走按端口全挡分支）");

            W("[3] 装规则");
            var cfg = new ShieldConfig();
            FirewallMode.Apply(cfg, progs, W);
            W("    读回规则列表");
            var rules = FirewallMode.ActiveRules();
            W("    已装 " + rules.Count + " 条：" + string.Join(", ", rules.ToArray()));
            Check(rules.Count >= 2, "出站+入站两条规则都在（共 " + rules.Count + " 条）");
            Check(rules.Contains(FirewallMode.RulePrefix + "all_out") || rules.Exists(r => r.Contains("out")), "有出站规则");
            Check(rules.Contains(FirewallMode.RulePrefix + "all_in") || rules.Exists(r => r.Contains("in")), "有入站规则");

            W("[4] 逐字段核对出站规则（读注册表原文）");
            var raw = RegFind("NcreShield_all_out");
            W("    " + (raw ?? "(空)"));
            Check(raw != null, "规则已写入防火墙注册表");
            if (raw != null)
            {
                Check(raw.Contains("Action=Block"), "Action=Block");
                Check(raw.Contains("Protocol=17"), "Protocol=17（UDP）");
                Check(raw.Contains("RPort=4705"), "远端端口 4705");
                Check(raw.Contains("Dir=Out"), "方向出站");
                Check(raw.Contains("Active=TRUE"), "已启用");
            }

            W("[5] 入站规则核对");
            var raw2 = RegFind("NcreShield_all_in");
            W("    " + (raw2 ?? "(空)"));
            Check(raw2 != null, "入站规则已写入");
            if (raw2 != null)
            {
                Check(raw2.Contains("Action=Block"), "入站 Action=Block");
                Check(raw2.Contains("RPort=4705"), "入站端口 4705");
                Check(raw2.Contains("Dir=In"), "方向入站");
            }

            W("[6] 清除并确认干净");
            FirewallMode.Remove(W);
            Check(FirewallMode.ActiveRules().Count == 0, "全部删除，系统回到原状");

            W("[7] 重复装/删三次不出错");
            for (int i = 0; i < 3; i++)
            {
                FirewallMode.Apply(cfg, progs, W);
                FirewallMode.Remove(W);
            }
            Check(FirewallMode.ActiveRules().Count == 0, "反复启停后无残留");
        }
    }
}
