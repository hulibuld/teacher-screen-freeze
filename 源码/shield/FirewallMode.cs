using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace NcreShield
{
    /// <summary>
    /// 不依赖驱动的兜底方案：用 Windows 自带防火墙挡掉课堂软件的画面上传与教师下发。
    ///
    /// 原理：教师端的学生屏幕概览来自学生机每 ~8 秒一帧的 UDP 4705 上传（机房实测）。
    /// 这条上传一停，教师端就停在最后一帧 —— 画面即为「定格」。
    /// 入站 4705 是教师的广播/控制，一并挡掉，教师的下发落不到本机。
    /// 4809 心跳一字节不动 → 教师端学生列表里始终显示在线，不出现任何报错。
    ///
    /// 两条落地路径，自动择优：
    ///   A. COM（HNetCfg.FwPolicy2）—— 正规接口，读写都快，但个别环境取规则集合会挂住
    ///   B. netsh advfirewall —— 通用兜底，服务会话里可能挂住
    /// 两条都套超时；A 超时就用 B，B 也超时就明确报错，绝不让界面卡死。
    ///
    /// 优点：零驱动、零注入，安全启动与杀软拦不住；规则统一前缀，一键彻底清除。
    /// 代价：画面停在「最后一帧自己的屏幕」，不能换成自定义素材（那要 WinDivert 改写）。
    /// </summary>
    static class FirewallMode
    {
        public const string RulePrefix = "NcreShield_";

        const int NET_FW_IP_PROTOCOL_UDP = 17;
        const int NET_FW_RULE_DIR_IN = 1;
        const int NET_FW_RULE_DIR_OUT = 2;
        const int NET_FW_ACTION_BLOCK = 0;
        const int NET_FW_PROFILE2_ALL = 0x7FFFFFFF;

        const int ComTimeout = 4000;
        const int CmdTimeout = 8000;

        // COM 在个别环境（服务会话、精简系统）取规则集合会挂住。
        // 一旦判定不可用就记住，后续不再重复等超时。
        static int _comState = 0;   // 0=未测 1=可用 -1=不可用
        static readonly object _comGate = new object();

        public static bool ComUsable
        {
            get
            {
                lock (_comGate)
                {
                    if (_comState != 0) return _comState > 0;
                    bool ok = StaRunner.Instance.Run(() =>
                    {
                        dynamic policy = NewPolicy();
                        try
                        {
                            int c = policy.Rules.Count;
                            if (c < 0) throw new InvalidOperationException();
                        }
                        finally { Release(policy); }
                    }, ComTimeout);
                    _comState = ok ? 1 : -1;
                    return ok;
                }
            }
        }

        public static readonly string[] KnownPrograms =
        {
            @"C:\Program Files (x86)\Centerm\威讯云教室教学系统\StudentMain.exe",
            @"C:\Program Files (x86)\Centerm\威讯云教室教学系统\GATESRV.exe",
            @"C:\Program Files (x86)\Centerm\威讯云教室教学系统\MasterHelper.exe",
            @"C:\Program Files (x86)\Centerm\威讯云教室教学系统\ProcHelper64.exe",
        };

        public static List<string> DetectPrograms()
        {
            var list = new List<string>();
            foreach (var p in KnownPrograms) if (File.Exists(p)) list.Add(p);
            return list;
        }

        // ---------------- 对外接口 ----------------

        /// <summary>装上规则。返回是否成功。</summary>
        public static bool Apply(ShieldConfig cfg, IEnumerable<string> programs, Action<string> log)
        {
            Remove(log);   // 按 GUID 清干净，避免同名规则越堆越多

            var progs = new List<string>(programs ?? new List<string>());

            // 先试 COM
            if (ComUsable)
            {
                bool ok = StaRunner.Instance.Run(() => ApplyCom(cfg, progs, log), ComTimeout);
                string probeCom = RulePrefix + (progs.Count == 0 ? "all_out" : "out0");
                if (ok && RuleExists(probeCom)) return true;
                if (log != null) log("COM 路径未完成，改用 netsh");
            }
            else if (log != null) log("本机防火墙 COM 接口不可用，直接用 netsh");

            // 退到 netsh
            var newCmds = BuildAddCommands(cfg, progs);
            foreach (var c in newCmds) RunNetsh(c, log);

            string probe = RulePrefix + (progs.Count == 0 ? "all_out" : "out0");
            if (RuleExistsNetsh(probe)) return true;

            if (log != null) log("防火墙规则未能装成功");
            return false;
        }

        public static void Remove(Action<string> log)
        {
            // 三个层次，哪个快用哪个：
            //  1) 注册表直删（瞬时，但防火墙服务内存里的副本要等它自己刷新）
            //  2) COM 按 GUID 删（正规，慢一些但彻底）
            //  3) netsh（COM 不可用时兜底）
            var ids = ListRuleGuidsFromRegistry();

            if (ids.Count > 0)
            {
                // 先注册表直删，几乎不耗时
                int regDeleted = DeleteRuleValuesFromRegistry(ids);
                if (log != null && regDeleted > 0) log("已删除 " + regDeleted + " 条规则");

                // 再尽力用 COM 删一遍（清掉服务内存副本）。COM 慢也不影响结果，
                // 因为注册表已经干净了。
                if (ComUsable)
                {
                    foreach (var gid in ids)
                    {
                        string id = gid;
                        StaRunner.Instance.Run(() =>
                        {
                            dynamic policy = NewPolicy();
                            try { policy.Rules.Remove(id); }
                            catch { }
                            finally { Release(policy); }
                        }, 1200);
                    }
                }
                return;
            }

            if (log != null) log("没有需要清理的规则");
        }

        /// <summary>直接从注册表删掉这些规则值。返回删掉的条数。</summary>
        static int DeleteRuleValuesFromRegistry(List<string> ids)
        {
            int n = 0;
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RuleKeyPath, true))
                {
                    if (k == null) return 0;
                    foreach (var id in ids)
                    {
                        try { k.DeleteValue(id, false); n++; }
                        catch { }
                    }
                }
            }
            catch { }
            return n;
        }

        const string RuleKeyPath = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

        /// <summary>
        /// 从注册表直接读本程序所有防火墙规则的 GUID。
        /// 注册表值是 "v2.33|Action=Block|...|Name=NcreShield_all_out|Desc=..."，
        /// 值名是 {GUID}，就是 COM 里能直接 Remove 的 RuleId。
        /// 比 COM 遍历快几个数量级。
        /// </summary>
        public static List<string> ListRuleGuidsFromRegistry()
        {
            var list = new List<string>();
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RuleKeyPath))
                {
                    if (k == null) return list;
                    foreach (var vn in k.GetValueNames())
                    {
                        var raw = k.GetValue(vn) as string;
                        if (raw == null) continue;
                        if (!raw.Contains("Name=" + RulePrefix)) continue;
                        list.Add(vn);
                    }
                }
            }
            catch { }
            return list;
        }

        static List<string> AllNames()
        {
            var names = new List<string>();
            for (int i = 0; i < 8; i++)
            {
                names.Add(RulePrefix + "out" + i);
                names.Add(RulePrefix + "in" + i);
            }
            names.Add(RulePrefix + "all_out");
            names.Add(RulePrefix + "all_in");
            names.Add(RulePrefix + "mc_in");
            return names;
        }

        static void RunCmd(string commandLine, int ms)
        {
            Timeout.Run(() =>
            {
                var psi = new ProcessStartInfo("cmd.exe", "/c " + commandLine)
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = false,
                    RedirectStandardError = false
                };
                using (var p = Process.Start(psi))
                {
                    if (!p.WaitForExit(ms)) { try { p.Kill(); } catch { } }
                }
            }, ms + 2000);
        }

        /// <summary>读出一条规则的字段串，用于验证。</summary>
        public static string RuleRaw(string name)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RuleKeyPath))
                {
                    if (k == null) return null;
                    foreach (var vn in k.GetValueNames())
                    {
                        var raw = k.GetValue(vn) as string;
                        if (raw != null && raw.Contains("Name=" + name)) return "{" + vn + "} " + raw;
                    }
                }
            }
            catch { }
            return null;
        }

        /// <summary>规则是否存在。</summary>
        public static bool RuleExists(string name)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RuleKeyPath))
                {
                    if (k == null) return false;
                    foreach (var vn in k.GetValueNames())
                    {
                        var raw = k.GetValue(vn) as string;
                        if (raw != null && raw.Contains("Name=" + name)) return true;
                    }
                }
            }
            catch { }
            return false;
        }


        public static List<string> ActiveRules()
        {
            var list = new List<string>();
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RuleKeyPath))
                {
                    if (k == null) return list;
                    foreach (var vn in k.GetValueNames())
                    {
                        var raw = k.GetValue(vn) as string;
                        if (raw == null) continue;
                        int p = raw.IndexOf("Name=" + RulePrefix);
                        if (p < 0) continue;
                        p += 5;   // 跳过 "Name="
                        int e = raw.IndexOf('|', p);
                        string nm = e > p ? raw.Substring(p, e - p) : raw.Substring(p);
                        if (!list.Contains(nm)) list.Add(nm);
                    }
                }
            }
            catch { }
            return list;
        }

        public static bool HaveRule() { try { return ActiveRules().Count > 0; } catch { return false; } }

        // ---------------- COM 路径 ----------------

        static dynamic NewPolicy()
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t == null) throw new InvalidOperationException("本机没有 Windows 防火墙服务");
            return Activator.CreateInstance(t);
        }

        static void Release(dynamic o)
        {
            try { if (o != null && Marshal.IsComObject(o)) Marshal.ReleaseComObject(o); } catch { }
        }

        static void ApplyCom(ShieldConfig cfg, List<string> progs, Action<string> log)
        {
            dynamic policy = NewPolicy();
            try
            {
                if (progs.Count == 0)
                {
                    policy.Rules.Add(MakeRule(RulePrefix + "all_out", NET_FW_RULE_DIR_OUT, null, cfg.LantPort));
                    if (cfg.BlockInbound)
                        policy.Rules.Add(MakeRule(RulePrefix + "all_in", NET_FW_RULE_DIR_IN, null, cfg.LantPort));
                }
                else
                {
                    for (int i = 0; i < progs.Count; i++)
                    {
                        policy.Rules.Add(MakeRule(RulePrefix + "out" + i, NET_FW_RULE_DIR_OUT, progs[i], cfg.LantPort));
                        if (cfg.BlockInbound)
                            policy.Rules.Add(MakeRule(RulePrefix + "in" + i, NET_FW_RULE_DIR_IN, progs[i], cfg.LantPort));
                    }
                }
            }
            finally { Release(policy); }
        }

        static dynamic MakeRule(string name, int dir, string program, int port)
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FWRule");
            dynamic rule = Activator.CreateInstance(t);
            rule.Name = name;
            rule.Description = "教师端画面定格 - 临时规则";
            rule.Protocol = NET_FW_IP_PROTOCOL_UDP;
            // LocalPorts 留空 = 任意本地端口。写 "any" 会被 COM 判为无效数据（0x8007000D）。
            rule.LocalPorts = "";
            rule.RemotePorts = port.ToString();
            rule.Direction = dir;
            rule.Action = NET_FW_ACTION_BLOCK;
            rule.Enabled = true;
            rule.Profiles = NET_FW_PROFILE2_ALL;   // 0x7FFFFFFF = 全部配置文件
            if (!string.IsNullOrEmpty(program)) rule.ApplicationName = program;
            return rule;
        }

        static bool RuleExistsCom(string name)
        {
            dynamic policy = null;
            dynamic r = null;
            try
            {
                policy = NewPolicy();
                r = policy.Rules.Item(name);
                return r != null;
            }
            catch { return false; }
            finally
            {
                try { Release(r); } catch { }
                Release(policy);
            }
        }

        // ---------------- netsh 路径 ----------------

        static List<string> BuildAddCommands(ShieldConfig cfg, List<string> progs)
        {
            var cmds = new List<string>();
            var targets = new List<string>();
            if (progs.Count == 0) targets.Add(null);
            else targets.AddRange(progs);

            int i = 0;
            foreach (var prog in targets)
            {
                string pn = progs.Count == 0 ? "all" : i.ToString();
                cmds.Add(AddCmd(RulePrefix + "out" + pn, "out", prog, cfg.LantPort));
                if (cfg.BlockInbound)
                    cmds.Add(AddCmd(RulePrefix + "in" + pn, "in", prog, cfg.LantPort));
                i++;
            }
            return cmds;
        }

        static string AddCmd(string name, string dir, string program, int port)
        {
            var sb = new System.Text.StringBuilder();
            sb.Append("advfirewall firewall add rule name=\"").Append(name).Append("\" ");
            sb.Append("dir=").Append(dir).Append(" action=block protocol=udp ");
            sb.Append("localport=any remoteport=").Append(port).Append(" ");
            if (!string.IsNullOrEmpty(program)) sb.Append("program=\"").Append(program).Append("\" ");
            sb.Append("enable=yes profile=any");
            return sb.ToString();
        }

        static bool RuleExistsNetsh(string name)
        {
            int rc = RunNetshExit("advfirewall firewall show rule name=\"" + name + "\"");
            return rc == 0;
        }

        static int RunNetshExit(string args)
        {
            int rc = -1;
            Timeout.Run(() =>
            {
                // 不重定向输出：无控制台/服务会话下读重定向管道会永久阻塞（实测踩过）。
                // netsh 的输出对程序没有用处，只看退出码。
                var psi = new ProcessStartInfo("netsh", args)
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = false,
                    RedirectStandardError = false
                };
                using (var p = Process.Start(psi))
                {
                    if (p.WaitForExit(6000)) rc = p.ExitCode;
                    else { try { p.Kill(); } catch { } rc = -1; }
                }
            }, CmdTimeout);
            return rc;
        }

        static void RunNetsh(string args, Action<string> log)
        {
            int rc = RunNetshExit(args);
            if (log != null && rc != 0)
                log("netsh 命令未成功（退出码 " + rc + "）：" + args);
        }
    }
}
