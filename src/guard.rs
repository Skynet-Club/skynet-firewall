//! 拦截（Linux）：自建 cgroup + nftables 的 socket cgroupv2 匹配。
//!
//! 做法：把目标进程搬进 `/sys/fs/cgroup/fwmon/<hash>/`，再让 nftables 丢掉
//! 「socket 属于这个 cgroup」的所有出站包。粒度为进程级——同一个终端里跑别的
//! 程序不受牵连。
//!
//! 三条纪律，缺一条都可能把人的网断掉：
//! 1. 只碰自己那张表 `inet fwmon`，策略恒为 accept，只 drop 明确点过的 cgroup。
//! 2. 每个被搬动的进程先记下原 cgroup 路径并落盘；退出/总闸关掉时按记录搬回。
//! 3. helper 一死就摘表——GUI 关窗口也会发 Release。宁可漏拦，不许误拦。
//!
//! 为什么不按 pid 匹配：iptables 的 `--pid-owner` 早已从内核移除，nftables 也没有
//! 按 pid 的匹配；按 socket 归属 cgroup 是当前内核唯一稳定的按进程手段。

use crate::model::{Conn, SecurityLevel};
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

pub const TABLE: &str = "fwmon";

/// 高危端口：远程控制类、明文老协议、老式文件共享。
/// 命中就在界面预警，并且默认在 input 链把它们的新连接挡掉。
///
/// 刻意**不含 22(SSH)**：这台机器靠它管理，误拦一次就得走到机器前。
/// 也不含 80/443 这类正常服务端口。
pub const HIGH_RISK_PORTS: &[(u16, &str)] = &[
    (3389, "RDP 远程桌面"),
    (5900, "VNC 远程桌面"),
    (5901, "VNC 远程桌面"),
    (5938, "TeamViewer"),
    (4899, "Radmin"),
    (23, "Telnet（明文）"),
    (445, "SMB 文件共享"),
    (135, "Windows RPC"),
    (139, "NetBIOS"),
    (512, "rexec（明文）"),
    (513, "rlogin（明文）"),
    (3306, "MySQL / MariaDB"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
    (9200, "Elasticsearch"),
    (2375, "Docker API（未加密）"),
    (5985, "WinRM（HTTP）"),
    (5986, "WinRM（HTTPS）"),
    (10000, "Webmin"),
];

/// 中级挡这一批：远程控制 + 老明文协议。这些端口在本机正常工作里基本用不到，
/// 被扫到就是风险。
const MEDIUM_PORTS: &[u16] = &[3389, 5900, 5901, 5938, 4899, 23, 445, 135, 139, 512, 513];

/// 高级再加这一批：数据库与管理面板。误暴露到公网就是被拖库/被控制。
const HIGH_EXTRA_PORTS: &[u16] = &[
    3306, 5432, 6379, 11211, 27017, 9200, 2375, 5985, 5986, 10000,
];

/// 某个级别要挡的端口。低 = 空。
pub fn ports_for(level: SecurityLevel) -> Vec<u16> {
    match level {
        SecurityLevel::Low => Vec::new(),
        SecurityLevel::Medium => MEDIUM_PORTS.to_vec(),
        SecurityLevel::High => {
            let mut v = MEDIUM_PORTS.to_vec();
            v.extend_from_slice(HIGH_EXTRA_PORTS);
            v
        }
    }
}

/// 从 `nft -j list table` 的输出里把所有 counter 加起来。
fn parse_counters(json: &[u8]) -> (u64, u64) {
    let doc: serde_json::Value = match serde_json::from_slice(json) {
        Ok(v) => v,
        Err(_) => return (0, 0),
    };
    let mut pkts = 0u64;
    let mut bytes = 0u64;
    let mut take = |c: &serde_json::Value| {
        pkts += c.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
        bytes += c.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    };
    if let Some(items) = doc.get("nftables").and_then(|v| v.as_array()) {
        for item in items {
            let Some(rule) = item.get("rule") else {
                continue;
            };
            // 真实输出里 counter 是 expr 数组里的一个元素（跟 match/drop 并列），
            // 不在 rule 顶层。照顶层找的话永远读回 0，而且看起来很"正常"。
            if let Some(exprs) = rule.get("expr").and_then(|v| v.as_array()) {
                for e in exprs {
                    if let Some(c) = e.get("counter") {
                        take(c);
                    }
                }
            }
            // 兼容顶层写法（老版本或被手写过的规则）
            if let Some(c) = rule.get("counter") {
                take(c);
            }
        }
    }
    (pkts, bytes)
}

/// 这个端口是不是高危，命中返回中文说明。
pub fn high_risk_label(port: u16) -> Option<&'static str> {
    HIGH_RISK_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, label)| *label)
}
pub const CG_ROOT: &str = "/sys/fs/cgroup/fwmon";
pub const STATE_FILE: &str = "/var/lib/skynet-firewall/restore.json";
/// 正在运行的 helper 的 pid。用来区分「残留规则」和「另一个实例正在用」——
/// 没有这个，第二个实例启动时会把第一个的规则当垃圾清掉。
pub const PID_FILE: &str = "/var/lib/skynet-firewall/helper.pid";
/// 用户设的拦截规则（意图）。跟 restore.json 分开：
/// 那个记的是「崩了以后怎么把进程搬回去」，这个记的是「用户想让谁断网」。
pub const RULES_FILE: &str = "/var/lib/skynet-firewall/rules.json";

/// 解析 rules.json：返回（拦截规则, 高危防护开关）。
///
/// 开关用 `Option` 是刻意的：老版本的文件里没有这个键，调用方据此退回默认「开」，
/// 而不是把它当成「用户关过」——升级不该悄悄改掉用户的安全设置。
fn parse_rules_doc(text: &str) -> (std::collections::HashSet<String>, Option<SecurityLevel>) {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return (std::collections::HashSet::new(), None);
    };
    let rules = doc
        .get("rules")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default();
    // 新格式：security_level: "low"|"medium"|"high"
    let level = doc
        .get("security_level")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            serde_json::from_value::<SecurityLevel>(serde_json::Value::String(s.into())).ok()
        })
        // 旧格式：high_risk_guard: true/false → 中 / 低
        .or_else(|| {
            doc.get("high_risk_guard")
                .and_then(|v| v.as_bool())
                .map(|on| {
                    if on {
                        SecurityLevel::Medium
                    } else {
                        SecurityLevel::Low
                    }
                })
        });
    (rules, level)
}

#[derive(Default)]
pub struct Guard {
    /// key → 被阻断时搬进 cgroup 的 pid
    blocked: HashMap<String, Vec<i32>>,
    /// pid → 原 cgroup 相对路径（如 /user.slice/user-1000.slice/.../app.scope）
    origins: HashMap<i32, String>,
    /// 用户设的持久规则。应用没开着的时候规则也留着，等它出现再拦。
    rules: std::collections::HashSet<String>,
    /// 安全级别。默认「中」：这是「默认拦截」的那一半。
    level: SecurityLevel,
}

impl Guard {
    pub fn new() -> Self {
        let (rules, level) = Self::read_rules();
        Self {
            blocked: HashMap::new(),
            origins: HashMap::new(),
            rules,
            // 老版本的 rules.json 没有这个字段，缺省「中」——默认拦截是产品取向，
            // 不能因为升级把用户的防护悄悄关掉，也不能默认拉到「高」去挡数据库端口。
            level: level.unwrap_or(SecurityLevel::Medium),
        }
    }

    fn read_rules() -> (std::collections::HashSet<String>, Option<SecurityLevel>) {
        std::fs::read_to_string(RULES_FILE)
            .map(|t| parse_rules_doc(&t))
            .unwrap_or_default()
    }

    fn save_rules(&self) {
        if let Some(dir) = Path::new(RULES_FILE).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(RULES_FILE, self.rules_doc().to_string()) {
            // 非特权模式下写不了 /var/lib，不是致命错误，规则只是这次运行有效
            eprintln!("持久化规则失败：{e}");
        }
    }

    /// rules.json 的内容。写盘和测试共用这一份，避免「测试里手抄一份结构、
    /// 正本写了另一个键」这种自洽型绿灯。
    fn rules_doc(&self) -> serde_json::Value {
        let list: Vec<&String> = self.rules.iter().collect();
        // 高危防护的开关也归这里：它和「拦谁」一样是用户的意图，重启后该保持原样
        serde_json::json!({
            "version": 1,
            "rules": list,
            "security_level": self.level,
        })
    }

    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    /// 换安全级别。改完立刻重写表，不等下一次快照。
    pub fn set_level(&mut self, level: SecurityLevel) -> Result<(), String> {
        self.level = level;
        // 意图先落盘：nft 万一失败，重启后界面读回来的仍是用户选的那个值
        self.save_rules();
        self.apply()
    }

    /// 盘上所有规则的 key
    pub fn rule_keys(&self) -> Vec<String> {
        self.rules.iter().cloned().collect()
    }

    /// 规则数（用户的意图，不管应用当前有没有在跑）
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// 还等着生效的规则：应用当前没在跑，或者还没被搬进 cgroup
    pub fn pending(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter(|k| !self.blocked.contains_key(*k))
            .cloned()
            .collect()
    }

    pub fn is_active(&self) -> bool {
        !self.blocked.is_empty()
    }

    pub fn blocked_keys(&self) -> Vec<String> {
        self.blocked.keys().cloned().collect()
    }

    /// 阻断一个应用：把它的进程搬进专属 cgroup，再重写 nft 表。
    pub fn block(&mut self, key: &str, pids: &[i32]) -> Result<(), String> {
        std::fs::create_dir_all(CG_ROOT).map_err(|e| format!("建 cgroup 目录失败：{e}"))?;
        let dir = format!("{CG_ROOT}/{}", cg_name(key));
        std::fs::create_dir_all(&dir).map_err(|e| format!("建 {dir} 失败：{e}"))?;

        let mut moved = Vec::new();
        for pid in pids {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            if let Some(orig) = read_cgroup(*pid) {
                self.origins.insert(*pid, orig);
            }
            match write_pid(&dir, *pid) {
                Ok(()) => moved.push(*pid),
                Err(e) => {
                    // 单个进程搬不动不该让整次操作失败，但必须让人知道。
                    eprintln!("搬移 pid {pid} 失败：{e}");
                }
            }
        }
        if moved.is_empty() {
            return Err("没有可搬移的进程（进程可能已退出）".into());
        }
        self.blocked.insert(key.to_string(), moved);
        // 规则落盘：关掉界面、重启机器以后这条拦截还认得回来
        self.rules.insert(key.to_string());
        self.save_rules();
        self.persist();
        self.apply()
    }

    /// 解除：先摘规则，再把进程搬回原 cgroup。
    pub fn unblock(&mut self, key: &str) -> Result<(), String> {
        let pids = self.blocked.remove(key).unwrap_or_default();
        self.rules.remove(key);
        self.save_rules();
        self.apply()?;
        self.restore_pids(&pids);
        self.drop_dir(key);
        self.persist();
        Ok(())
    }

    /// 摘掉当前生效的规则、把进程搬回原位。GUI 关闭、helper 退出走这里。
    ///
    /// 注意：**不清 rules**。rules 是「用户想让谁断网」的意图，关一次窗口不该忘掉；
    /// 下次启动读回来，应用一出现就重新拦住。要取消拦截，只能在界面上逐个解除。
    pub fn release(&mut self) -> Result<(), String> {
        let pids: Vec<i32> = self.blocked.values().flatten().copied().collect();
        let keys: Vec<String> = self.blocked.keys().cloned().collect();
        self.blocked.clear();
        let del = Command::new("nft")
            .args(["delete", "table", "inet", TABLE])
            .output();
        if let Ok(out) = del {
            if !out.status.success() {
                // 表本来就不存在是正常情况
                let err = String::from_utf8_lossy(&out.stderr);
                if !err.contains("No such file") && !err.contains("does not exist") {
                    eprintln!("删表提示：{}", err.trim());
                }
            }
        }
        self.restore_pids(&pids);
        for key in &keys {
            self.drop_dir(key);
        }
        let _ = std::fs::remove_dir(CG_ROOT); // 空了才删得掉，非空会失败，无妨
        self.origins.clear();
        self.persist();
        Ok(())
    }

    /// 断掉该应用**已经建立**的连接。
    ///
    /// 为什么必须这一步：nft 的 `socket cgroupv2` 看的是 socket 创建时绑定的
    /// cgroup，进程被搬进受控 cgroup 之前建立的长连接不受新规则约束（实测：
    /// 规则已生效，curl 那条老连接还在满速跑）。所以先上规则、再按五元组
    /// 精确掐掉旧的，应用重连时才会撞上规则。
    pub fn kill_established(&self, conns: &[Conn]) {
        for c in conns {
            if c.proto != "tcp" || c.listen {
                continue;
            }
            let Some((ip, port)) = c.peer.rsplit_once(':') else {
                continue;
            };
            if ip.is_empty() || port == "*" || port.is_empty() {
                continue;
            }
            // sport 定本地端口、dst+dport 定对端：只掐这一条，不牵连别的进程。
            let filter = format!(
                "sport = :{} and dst {} and dport = :{}",
                c.local_port, ip, port
            );
            let _ = Command::new("ss").args(["-K", "-t", &filter]).output();
        }
    }

    /// 把新出现的 pid 拉回受控 cgroup（进程重启后仍要维持阻断）。
    /// 已在里面的直接跳过，不做多余写盘。
    pub fn enforce(&mut self, key: &str, pids: &[i32]) {
        let dir = format!("{CG_ROOT}/{}", cg_name(key));
        let want = format!("/fwmon/{}", cg_name(key));
        let mut members = self.blocked.get(key).cloned().unwrap_or_default();
        let mut changed = false;
        for pid in pids {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            if read_cgroup(*pid).as_deref() == Some(want.as_str()) {
                continue;
            }
            if let Some(orig) = read_cgroup(*pid) {
                self.origins.insert(*pid, orig);
            }
            if write_pid(&dir, *pid).is_ok() {
                members.push(*pid);
                changed = true;
            }
        }
        if changed {
            members.sort_unstable();
            members.dedup();
            self.blocked.insert(key.to_string(), members);
            self.persist();
        }
    }

    /// 解除后删掉空的 cgroup 目录，别在系统里留一串空壳。
    fn drop_dir(&self, key: &str) {
        let dir = format!("{CG_ROOT}/{}", cg_name(key));
        let busy = std::fs::read_to_string(format!("{dir}/cgroup.procs"))
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !busy {
            let _ = std::fs::remove_dir(&dir);
        }
    }

    fn restore_pids(&self, pids: &[i32]) {
        for pid in pids {
            let Some(orig) = self.origins.get(pid) else {
                continue;
            };
            if !Path::new(&format!("/proc/{pid}")).exists() {
                continue; // 进程已经没了，不用管
            }
            let target = format!("/sys/fs/cgroup{orig}");
            if let Err(e) = write_pid(&target, *pid) {
                eprintln!("把 pid {pid} 搬回 {target} 失败：{e}（进程仍在 fwmon cgroup 内，重启后自动清理）");
            }
        }
    }

    /// 重写 nft 表。表小、条数少，整表重写比增量维护简单且不会残留。
    fn apply(&self) -> Result<(), String> {
        // 先删旧表（不存在就忽略），避免重复规则堆积。
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", TABLE])
            .output();

        let script = self.build_script();
        if script.is_empty() {
            return Ok(());
        }

        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("启动 nft 失败：{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("写入 nft 脚本失败：{e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("等待 nft 失败：{e}"))?;
        if !out.status.success() {
            return Err(format!(
                "nft 拒绝了规则：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    /// 从内核读回规则计数（包数, 字节数）。
    ///
    /// 认的是 nft 自己记的账，不是我们数的——这是「拦截真的生效」最便宜的第三方证据。
    /// 表不存在（没规则 / 没权限）时返回 0，不要当错误。
    pub fn read_counters(&self) -> (u64, u64) {
        let out = match Command::new("nft")
            .args(["-j", "list", "table", "inet", TABLE])
            .output()
        {
            Ok(o) if o.status.success() => o.stdout,
            _ => return (0, 0),
        };
        parse_counters(&out)
    }

    /// 生成要交给 nft 的脚本。空字符串表示「什么都不用建」。
    fn build_script(&self) -> String {
        // 没有任何要挡的东西（既没有应用规则、级别又停在「低」）就不建表
        if self.blocked.is_empty() && self.level == SecurityLevel::Low {
            return String::new();
        }

        let mut script = String::new();
        script.push_str(&format!("table inet {TABLE} {{\n"));

        // 出站：按 cgroup 挡掉个别应用的全部流量
        script.push_str("  chain out {\n");
        script.push_str("    type filter hook output priority 0; policy accept;\n");
        for key in self.blocked.keys() {
            // 路径相对 /sys/fs/cgroup 是 fwmon/<h>，所以 level 2。
            // counter 的两个词让内核自己记账：拦了多少包、多少字节，
            // 「拦住了」就不再只靠我们口头声明。
            script.push_str(&format!(
                "    socket cgroupv2 level 2 \"fwmon/{}\" counter drop\n",
                cg_name(key)
            ));
        }
        script.push_str("  }\n");

        // 入站：挡高危端口的新连接。
        // 这里只能按端口、不能按进程——nft 的 socket 表达式只在 output 链有意义，
        // 入站方向的包根本没有"本机哪个 socket 在收"这个上下文。
        let ports = ports_for(self.level);
        if !ports.is_empty() {
            let list: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
            script.push_str("  chain in {\n");
            script.push_str("    type filter hook input priority 0; policy accept;\n");
            // iifname != "lo" 不是可选项：zulip → redis(6379) / postgres(5432) 走的就是
            // input 链，高级档不排除回环就会把自己的服务断掉。
            script.push_str(&format!(
                "    iifname != \"lo\" tcp dport {{ {} }} ct state new counter drop\n",
                list.join(", ")
            ));
            script.push_str("  }\n");
        }

        script.push_str("}\n");
        script
    }

    /// 落盘恢复信息。helper 崩了以后有人能照这份文件把进程搬回去。
    fn persist(&self) {
        if let Some(dir) = Path::new(STATE_FILE).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let doc = serde_json::json!({
            "blocked": self.blocked,
            "origins": self.origins,
        });
        let _ = std::fs::write(STATE_FILE, doc.to_string());
    }

    /// 启动时清理「上次没来得及收拾」的规则。
    ///
    /// helper 被 `kill -9` 时没有机会摘表，nft 规则和 cgroup 会留在系统里，
    /// 被拦的应用会一直断网而界面上看不出来。这里在启动时补一刀。
    ///
    /// 必须先看 pid 文件：如果另一个 helper 还活着，规则是它在用的，不能碰。
    pub fn recover_if_stale() -> Option<String> {
        if let Ok(text) = std::fs::read_to_string(PID_FILE) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                if pid > 0 && Path::new(&format!("/proc/{pid}")).exists() {
                    return None; // 有实例在跑，规则是活的
                }
            }
        }
        let stale = std::fs::read_to_string(STATE_FILE)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .map(|doc| {
                let count = |k: &str| {
                    doc.get(k)
                        .and_then(|v| v.as_object())
                        .map(|o| o.len())
                        .unwrap_or(0)
                };
                count("blocked") + count("origins")
            })
            .unwrap_or(0);
        if stale == 0 {
            return None;
        }
        match Self::recover_from_disk() {
            Ok(msg) => Some(format!("上次异常退出，{msg}")),
            Err(e) => Some(format!("清理残留规则失败：{e}")),
        }
    }

    /// 认领 pid 文件；退出时删掉。
    pub fn claim_pid_file() {
        if let Some(dir) = Path::new(PID_FILE).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(PID_FILE, std::process::id().to_string());
    }

    pub fn release_pid_file() {
        let _ = std::fs::remove_file(PID_FILE);
    }

    /// 独立恢复入口：`fwhelper --release`。给手工收拾残局用。
    pub fn recover_from_disk() -> Result<String, String> {
        let text =
            std::fs::read_to_string(STATE_FILE).map_err(|e| format!("读不到 {STATE_FILE}：{e}"))?;
        let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let empty = std::collections::HashMap::<String, String>::new();
        let origins = doc
            .get("origins")
            .and_then(|v| serde_json::from_value::<HashMap<String, String>>(v.clone()).ok())
            .unwrap_or(empty);
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", TABLE])
            .output();
        let mut n = 0;
        for (pid, orig) in origins {
            let Ok(pid) = pid.parse::<i32>() else {
                continue;
            };
            if !Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            if write_pid(&format!("/sys/fs/cgroup{orig}"), pid).is_ok() {
                n += 1;
            }
        }
        // 清空记录：不清的话下次启动还会把它当成残留，反复提示。
        let _ = std::fs::write(STATE_FILE, r#"{"blocked":{},"origins":{}}"#);
        Ok(format!("已摘掉拦截表，{n} 个进程搬回原 cgroup"))
    }
}

/// cgroup 目录名用哈希：key 里有路径和斜杠，不能直接当目录名。
fn cg_name(key: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("a{h:016x}")
}

fn write_pid(dir: &str, pid: i32) -> Result<(), String> {
    std::fs::write(format!("{dir}/cgroup.procs"), pid.to_string()).map_err(|e| e.to_string())
}

/// `/proc/<pid>/cgroup` 里那行 `0::/user.slice/...` 的路径部分。
fn read_cgroup(pid: i32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// nft -j 的计数解析：多个规则要累加，坏输入不能 panic。
    #[test]
    fn counters_are_summed_and_robust() {
        // 这段是 `nft -j list table inet fwmon` 的**真实**输出结构：
        // counter 在 expr 数组里，跟 match/drop 并列。之前按 rule 顶层找，
        // 单测绿、真机读回 0——所以这里必须用真结构。
        let j = br#"{"nftables": [
          {"metainfo": {"version": "1.1.6"}},
          {"table": {"family": "inet", "name": "fwmon", "handle": 15}},
          {"rule": {"family": "inet", "table": "fwmon", "chain": "in", "handle": 2,
            "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 3389}},
                     {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
                     {"counter": {"packets": 3, "bytes": 180}},
                     {"drop": null}]}},
          {"rule": {"expr": [{"counter": {"packets": 7, "bytes": 420}}, {"drop": null}]}}
        ]}"#;
        assert_eq!(
            parse_counters(j),
            (10, 600),
            "expr 里的 counter 要读出来并累加"
        );

        assert_eq!(parse_counters(b""), (0, 0), "空输入不能 panic");
        assert_eq!(parse_counters(b"not json"), (0, 0), "坏 JSON 不能 panic");
        assert_eq!(parse_counters(br#"{"nftables":[]}"#), (0, 0));
    }

    /// 高危端口清单：远程控制/明文类要命中，SSH 和正常服务不能误伤。
    #[test]
    fn high_risk_port_list_is_sane() {
        assert!(high_risk_label(3389).is_some(), "RDP 必须算高危");
        assert!(high_risk_label(5900).is_some(), "VNC 必须算高危");
        assert!(high_risk_label(23).is_some(), "Telnet 必须算高危");
        // 22 是这台机器的管理通道，误拦就得走到机器跟前
        assert!(high_risk_label(22).is_none(), "SSH 不能列入");
        assert!(high_risk_label(80).is_none());
        assert!(high_risk_label(443).is_none());
    }

    /// 高危防护开着时，脚本里必须有 input 链；关掉就只剩 output。
    #[test]
    fn script_builds_input_chain_for_high_risk_ports() {
        let mut g = Guard::new();
        g.blocked.clear();
        g.rules.clear();

        g.level = SecurityLevel::Medium;
        let on = g.build_script();
        assert!(on.contains("hook input"), "开着必须有 input 链:\n{on}");
        assert!(on.contains("3389"), "3389 要在拦截列表里:\n{on}");
        assert!(
            on.contains("ct state new"),
            "只挡新建连接，别掐已有的:\n{on}"
        );
        assert!(!on.contains(" 22,"), "不能把 SSH 挡了:\n{on}");
        println!("---SCRIPT---\n{on}---END---");

        // 低档 + 没有应用规则 = 完全不该建表
        g.level = SecurityLevel::Low;
        assert!(g.build_script().is_empty(), "关掉且无应用规则时不该建表");
    }

    /// 规则集合的语义：新设的规则算「等生效」，生效后不再重复。
    /// 这里不碰真实文件，只验集合逻辑。
    #[test]
    fn rules_track_intent_separately_from_effect() {
        let mut g = Guard::new();
        g.rules.clear();
        g.blocked.clear();

        g.rules.insert("/usr/bin/wechat#1000".to_string());
        assert_eq!(g.rule_count(), 1);
        assert_eq!(g.pending().len(), 1, "还没生效的规则应出现在 pending 里");

        // 模拟生效
        g.blocked
            .insert("/usr/bin/wechat#1000".to_string(), vec![123]);
        assert_eq!(g.pending().len(), 0, "生效之后不该再算 pending");
        assert_eq!(g.rule_count(), 1, "生效与否不影响规则数");

        g.rules.remove("/usr/bin/wechat#1000");
        assert_eq!(g.rule_count(), 0);
    }

    /// 安全级别要能跨重启，并且读得懂更老的二态字段（true → 中，false → 低）。
    #[test]
    fn security_level_round_trips_and_reads_the_old_bool() {
        // 最老的格式：只有 rules，没有开关也没有级别 → None，调用方给「中」
        let (rules, lv) = parse_rules_doc(r#"{"version":1,"rules":["/usr/bin/wechat#1000"]}"#);
        assert_eq!(rules.len(), 1, "规则本身仍要读出来");
        assert_eq!(lv, None, "缺字段必须回 None，让调用方退回默认中");

        // 1.0.44 的二态字段
        let (_, lv) = parse_rules_doc(r#"{"version":1,"rules":[],"high_risk_guard":false}"#);
        assert_eq!(lv, Some(SecurityLevel::Low));
        let (_, lv) = parse_rules_doc(r#"{"version":1,"rules":[],"high_risk_guard":true}"#);
        assert_eq!(lv, Some(SecurityLevel::Medium));

        // 新格式：三档
        let (_, lv) = parse_rules_doc(r#"{"version":1,"rules":[],"security_level":"high"}"#);
        assert_eq!(lv, Some(SecurityLevel::High));
        let (_, lv) = parse_rules_doc(r#"{"version":1,"rules":[],"security_level":"low"}"#);
        assert_eq!(lv, Some(SecurityLevel::Low));

        // 坏文件不能 panic，也不能当成某一档
        let (_, lv) = parse_rules_doc("not json");
        assert_eq!(lv, None);

        // 写盘用的文档必须能被同一个解析器读回（避免「测试手抄一份结构」的自洽绿灯）
        let mut g = Guard::new();
        g.level = SecurityLevel::High;
        assert_eq!(
            parse_rules_doc(&g.rules_doc().to_string()).1,
            Some(SecurityLevel::High),
            "写盘和读盘必须同源"
        );
    }

    /// 三档的端口集合必须是「低 ⊂ 中 ⊂ 高」，高级真的覆盖数据库与管理面板。
    #[test]
    fn security_levels_widen_the_port_set() {
        assert!(
            ports_for(SecurityLevel::Low).is_empty(),
            "低档不自动挡任何端口"
        );
        let medium = ports_for(SecurityLevel::Medium);
        let high = ports_for(SecurityLevel::High);
        assert_eq!(medium.len(), 11, "中级 11 个：{medium:?}");
        assert_eq!(high.len(), 21, "高级 21 个：{high:?}");
        assert!(medium.iter().all(|p| high.contains(p)), "高级必须包含中级");
        assert!(
            high.contains(&6379) && high.contains(&3306),
            "高级要挡数据库端口"
        );
        assert!(!medium.contains(&6379), "中级不碰数据库端口");
        for lv in [
            SecurityLevel::Low,
            SecurityLevel::Medium,
            SecurityLevel::High,
        ] {
            assert!(!ports_for(lv).contains(&22), "SSH 任何一档都不能挡");
        }
    }

    /// 入站规则必须排除回环：zulip → redis(6379)/postgres(5432) 走的就是 input 链。
    #[test]
    fn inbound_rule_excludes_loopback() {
        let mut g = Guard::new();
        g.blocked.clear();
        g.level = SecurityLevel::High;
        let script = g.build_script();
        assert!(
            script.contains("iifname != \"lo\""),
            "必须排除 lo：\n{script}"
        );
        assert!(script.contains("6379"), "高级要挡 6379：\n{script}");
        assert!(script.contains("ct state new"), "只挡新建连接：\n{script}");
        assert!(script.contains("policy accept"), "默认放行：\n{script}");
    }

    #[test]
    fn cgroup_name_is_stable_and_path_safe() {
        let a = cg_name("/usr/bin/wechat#1000");
        let b = cg_name("/usr/bin/wechat#1000");
        assert_eq!(a, b);
        assert!(!a.contains('/'), "cgroup 目录名不能含斜杠");
        assert_eq!(a.len(), 17);
        assert_ne!(a, cg_name("/usr/bin/wechat#1001"));
    }

    #[test]
    fn nft_script_only_ever_drops_our_own_cgroups() {
        let mut g = Guard::new();
        g.level = SecurityLevel::Low; // 只看 out 链
        g.blocked.insert("/usr/bin/x#0".into(), vec![]);
        // 用真实生成函数，别再手抄一份规则串——抄本改了、正本没改，测试还是绿的
        let script = g.build_script();
        assert!(script.contains("policy accept"), "默认策略必须是放行");
        assert_eq!(
            script.matches("drop").count(),
            1,
            "只 drop 点过的那个 cgroup"
        );
        assert!(script.contains(&format!("fwmon/{}", cg_name("/usr/bin/x#0"))));
        assert!(script.contains("counter"), "要有内核计数器：\n{script}");
    }
}
