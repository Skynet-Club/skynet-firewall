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

use crate::model::Conn;
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

pub const TABLE: &str = "fwmon";
pub const CG_ROOT: &str = "/sys/fs/cgroup/fwmon";
pub const STATE_FILE: &str = "/var/lib/skynet-firewall/restore.json";
/// 正在运行的 helper 的 pid。用来区分「残留规则」和「另一个实例正在用」——
/// 没有这个，第二个实例启动时会把第一个的规则当垃圾清掉。
pub const PID_FILE: &str = "/var/lib/skynet-firewall/helper.pid";
/// 用户设的拦截规则（意图）。跟 restore.json 分开：
/// 那个记的是「崩了以后怎么把进程搬回去」，这个记的是「用户想让谁断网」。
pub const RULES_FILE: &str = "/var/lib/skynet-firewall/rules.json";

#[derive(Default)]
pub struct Guard {
    /// key → 被阻断时搬进 cgroup 的 pid
    blocked: HashMap<String, Vec<i32>>,
    /// pid → 原 cgroup 相对路径（如 /user.slice/user-1000.slice/.../app.scope）
    origins: HashMap<i32, String>,
    /// 用户设的持久规则。应用没开着的时候规则也留着，等它出现再拦。
    rules: std::collections::HashSet<String>,
}

impl Guard {
    pub fn new() -> Self {
        Self {
            blocked: HashMap::new(),
            origins: HashMap::new(),
            rules: Self::load_rules(),
        }
    }

    fn load_rules() -> std::collections::HashSet<String> {
        std::fs::read_to_string(RULES_FILE)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|doc| doc.get("rules").cloned())
            .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
            .map(|v| v.into_iter().collect())
            .unwrap_or_default()
    }

    fn save_rules(&self) {
        if let Some(dir) = Path::new(RULES_FILE).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let list: Vec<&String> = self.rules.iter().collect();
        let doc = serde_json::json!({ "version": 1, "rules": list });
        if let Err(e) = std::fs::write(RULES_FILE, doc.to_string()) {
            // 非特权模式下写不了 /var/lib，不是致命错误，规则只是这次运行有效
            eprintln!("持久化规则失败：{e}");
        }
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
            let Some((ip, port)) = c.peer.rsplit_once(':') else { continue };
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
            let Some(orig) = self.origins.get(pid) else { continue };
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
        let _ = Command::new("nft").args(["delete", "table", "inet", TABLE]).output();

        if self.blocked.is_empty() {
            return Ok(());
        }

        let mut script = String::new();
        script.push_str(&format!("table inet {TABLE} {{\n"));
        script.push_str("  chain out {\n");
        script.push_str("    type filter hook output priority 0; policy accept;\n");
        for key in self.blocked.keys() {
            // 路径相对 /sys/fs/cgroup 是 fwmon/<h>，所以 level 2
            script.push_str(&format!(
                "    socket cgroupv2 level 2 \"fwmon/{}\" drop\n",
                cg_name(key)
            ));
        }
        script.push_str("  }\n}\n");

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("无法执行 nft：{e}"))?;
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().ok_or("nft stdin 不可用")?;
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("写 nft 脚本失败：{e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "nft 应用失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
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
        let text = std::fs::read_to_string(STATE_FILE).map_err(|e| format!("读不到 {STATE_FILE}：{e}"))?;
        let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let empty = std::collections::HashMap::<String, String>::new();
        let origins = doc
            .get("origins")
            .and_then(|v| serde_json::from_value::<HashMap<String, String>>(v.clone()).ok())
            .unwrap_or(empty);
        let _ = Command::new("nft").args(["delete", "table", "inet", TABLE]).output();
        let mut n = 0;
        for (pid, orig) in origins {
            let Ok(pid) = pid.parse::<i32>() else { continue };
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
        g.blocked.insert("/usr/bin/wechat#1000".to_string(), vec![123]);
        assert_eq!(g.pending().len(), 0, "生效之后不该再算 pending");
        assert_eq!(g.rule_count(), 1, "生效与否不影响规则数");

        g.rules.remove("/usr/bin/wechat#1000");
        assert_eq!(g.rule_count(), 0);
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
        g.blocked.insert("/usr/bin/x#0".into(), vec![]);
        let mut script = String::new();
        script.push_str(&format!("table inet {TABLE} {{\n"));
        script.push_str("  chain out {\n");
        script.push_str("    type filter hook output priority 0; policy accept;\n");
        for key in g.blocked.keys() {
            script.push_str(&format!(
                "    socket cgroupv2 level 2 \"fwmon/{}\" drop\n",
                cg_name(key)
            ));
        }
        script.push_str("  }\n}\n");
        assert!(script.contains("policy accept"), "默认策略必须是放行");
        assert_eq!(script.matches("drop").count(), 1, "只 drop 点过的那个 cgroup");
        assert!(script.contains(&format!("fwmon/{}", cg_name("/usr/bin/x#0"))));
    }
}
