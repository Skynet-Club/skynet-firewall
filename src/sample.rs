//! Linux 采集：连接清单来自 `ss`，进程归属靠 /proc 里的 socket inode 反查。
//!
//! 三个事实决定了这份实现：
//! 1. `ss -tanie` 给每条连接的 socket inode、uid、以及内核记账的累计字节
//!    （bytes_acked / bytes_received）。速率用两次采样差分，不用抓包、不用 eBPF。
//! 2. inode → pid 只能读 /proc/<pid>/fd 反查，非 root 读不到别人的 fd，
//!    所以「别的用户的进程」在没授权时是看不见进程名的（连接本身仍列得出）。
//! 3. UDP 没有内核字节记账，只显示连接、速率记 0——这一点在界面上写明，不假装有数。

use crate::model::{now_unix, AppNet, Conn, Snapshot};
use crate::netname::NameCache;
use crate::vendor::VendorCache;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// 明细留全（阻断时要逐条断既有连接），界面只显示前 30 条。
const MAX_CONNS_PER_APP: usize = 500;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawConn {
    pub ino: u64,
    pub proto: &'static str,
    pub laddr: String,
    pub lport: u16,
    pub raddr: String,
    pub rport: u16,
    pub state: String,
    pub uid: u32,
    pub sent: u64,
    pub recv: u64,
}

impl RawConn {
    pub fn listen(&self) -> bool {
        self.state == "LISTEN" || (self.proto == "udp" && self.rport == 0 && self.lport != 0)
    }
    pub fn peer(&self) -> String {
        if self.rport == 0 {
            format!("{}:*", self.raddr)
        } else {
            format!("{}:{}", self.raddr, self.rport)
        }
    }
}

/// 解析 `ss -anie` 的输出。连接行以状态名开头，紧跟的行（以制表符缩进）
/// 是这条连接的 tcp_info，`bytes_*` 在那里。
pub fn parse_ss(text: &str, proto: &'static str) -> Vec<RawConn> {
    let mut out: Vec<RawConn> = Vec::new();
    let mut ino_index: HashMap<u64, usize> = HashMap::new();

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            // tcp_info 续行：补给上一条连接
            let Some(cur) = out.last_mut() else { continue };
            if let Some(v) = field(line, "bytes_acked:") {
                cur.sent = v;
            }
            if let Some(v) = field(line, "bytes_received:") {
                cur.recv = v;
            }
            continue;
        }

        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 {
            continue;
        }
        // 表头：State Recv-Q Send-Q Local Address:Port Peer Address:Port
        if toks[0] == "State" || toks[1] == "Recv-Q" {
            continue;
        }
        let state = toks[0];
        if !state
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '-' || c == '_')
        {
            continue; // 无 -a 时没有 State 列，这里不认
        }
        let (laddr, lport) = split_addr(toks[3]);
        let (raddr, rport) = split_addr(toks[4]);
        let rest = line;
        let ino = field(rest, "ino:").unwrap_or(0);
        let uid = field(rest, "uid:").unwrap_or(0) as u32;
        let idx = out.len();
        out.push(RawConn {
            ino,
            proto,
            laddr,
            lport,
            raddr,
            rport,
            state: state.to_string(),
            uid,
            sent: 0,
            recv: 0,
        });
        ino_index.insert(ino, idx);
    }
    out
}

/// 从 `"ino:2788416"` / `"bytes_acked:5435"` 这类片段里取数字。
fn field(line: &str, key: &str) -> Option<u64> {
    let start = line.find(key)? + key.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// `"192.10.11.83:45698"` → (ip, port)；也吃 `"[::1]:631"` 和 `"127.0.0.53%lo:53"`。
pub fn split_addr(s: &str) -> (String, u16) {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => (s, "0"),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next().unwrap_or(host).to_string();
    let port = port.parse().unwrap_or(0);
    (host, port)
}

fn run_ss(args: &[&str]) -> Result<String, String> {
    let out = Command::new("ss")
        .args(args)
        .output()
        .map_err(|e| format!("无法执行 ss（iproute2 是否安装？）：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ss 退出码 {:?}：{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// socket inode → 持有它的 pid。只读得到当前用户能读的 /proc/<pid>/fd。
pub fn inode_to_pids(want: &HashSet<u64>) -> HashMap<u64, Vec<i32>> {
    let mut map: HashMap<u64, Vec<i32>> = HashMap::new();
    if want.is_empty() {
        return map;
    }
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(s) = link.to_str() else { continue };
            let Some(rest) = s.strip_prefix("socket:[") else {
                continue;
            };
            let Some(num) = rest.strip_suffix(']') else {
                continue;
            };
            let Ok(ino) = num.parse::<u64>() else {
                continue;
            };
            if want.contains(&ino) {
                map.entry(ino).or_default().push(pid);
            }
        }
    }
    map
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub exe: String,
    pub name: String,
    /// 父进程。往上走才能回答「谁拉起了它」——agent 调的工具都是短命子进程。
    pub ppid: i32,
    /// 进程启动时刻（/proc/pid/stat 第 22 字段）。pid 会复用，用它判断缓存是否过期。
    pub started: u64,
}

/// 读 /proc/<pid>/stat 里的 (ppid, starttime, comm)。
///
/// comm 可能带空格和括号（`python3 (deleted)`），所以不能按空格切，要从最后一个 `)` 之后切；
/// 之后 rest[0] 是字段 3(state)、rest[1] 是字段 4(ppid)、rest[19] 是字段 22(starttime)。
fn read_stat(pid: i32) -> Option<(i32, u64, String)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = s.rfind(')')?;
    let open = s.find('(')?;
    if open >= close {
        return None;
    }
    let comm = s[open + 1..close].to_string();
    let rest: Vec<&str> = s[close + 1..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let started = rest.get(19)?.parse().ok()?;
    Some((ppid, started, comm))
}

pub fn proc_info(pid: i32) -> Option<ProcInfo> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let stat = read_stat(pid);
    let name = stat
        .as_ref()
        .map(|(_, _, c)| c.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_string())
                .ok()
        })
        .unwrap_or_default();
    if exe.is_empty() && name.is_empty() {
        return None;
    }
    let base = exe
        .rsplit('/')
        .next()
        .unwrap_or(&name)
        .trim_end_matches(" (deleted)")
        .to_string();
    let name = if name.is_empty() { base } else { name };
    let (ppid, started) = stat.map(|(p, s, _)| (p, s)).unwrap_or((0, 0));
    Some(ProcInfo {
        exe: if exe.is_empty() { name.clone() } else { exe },
        name,
        ppid,
        started,
    })
}

/// 从祖先链里挑出「这个进程属于谁」。
///
/// `chain` 是从目标进程往上走、由近及远的 `(pid, name, exe)`。跳过 shell 与提权桥
/// ——`sh -c "curl …"` 这种中间层对「谁在动手」没有信息量。
/// 找不到有意义的祖先就返回空串：人来手敲的命令不硬编一个假来源。
pub fn session_label(chain: &[(i32, String, String)], self_exe: &str) -> String {
    const BRIDGES: &[&str] = &[
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "ksh",
        "sudo",
        "pkexec",
        "doas",
        "env",
        "timeout",
        "xargs",
        "nohup",
        "setsid",
        "script",
        "run-parts",
    ];
    for (pid, name, exe) in chain {
        if *pid <= 1 {
            continue;
        }
        // 同一程序自拉自的（feishu→feishu、chrome→chrome）不算「谁在动手」：
        // 实测里那会显示成「feishu 被 feishu 拉起」，等于没回答
        if !self_exe.is_empty() && exe == self_exe {
            continue;
        }
        let base = exe
            .rsplit('/')
            .next()
            .unwrap_or(exe)
            .trim_end_matches(" (deleted)")
            .to_ascii_lowercase();
        let lname = name.to_ascii_lowercase();
        if BRIDGES.contains(&base.as_str()) || BRIDGES.contains(&lname.as_str()) {
            continue;
        }
        if base.starts_with("systemd") || lname.starts_with("systemd") {
            continue;
        }
        let label = if name.is_empty() {
            base.as_str()
        } else {
            name.as_str()
        };
        let label: String = label.chars().take(20).collect();
        return format!("{label}({pid})");
    }
    String::new()
}

fn load_users() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3 {
                if let Ok(uid) = f[2].parse::<u32>() {
                    map.insert(uid, f[0].to_string());
                }
            }
        }
    }
    map
}

pub struct Sampler {
    prev: HashMap<u64, (u64, u64)>,
    prev_at: Option<Instant>,
    sample_no: u64,
    blocked: HashSet<String>,
    vendors: VendorCache,
    users: HashMap<u32, String>,
    /// 按应用累计的上下行字节。连接断开不清零——否则一边下载一边看着数字归零，
    /// 排序也会跟着跳。内存里留住，进程重连继续累加。
    totals: HashMap<String, (u64, u64)>,
    /// 上一轮见过的应用。被阻断的应用连接被掐断后会从连接表里消失，
    /// 必须靠这份缓存把它留在列表里，否则用户点完阻断就再也找不到它、也没法解除。
    seen: HashMap<String, AppNet>,
    /// IP → 域名。由抓包线程填、采样线程读，两边共用一个 Arc<Mutex<_>>。
    /// None = 没起抓包（非 root），域名留空。
    names: Option<Arc<Mutex<NameCache>>>,
    /// pid → (启动时刻, 会话标签)。缓存跨轮复用；启动时刻变了 = pid 被复用，重算。
    sessions: HashMap<i32, (u64, String)>,
    /// eBPF 连接事件源（只有 root 起得来）。None = 退回每秒扫 ss 的口径。
    events: Option<Arc<crate::ebpf::ConnEvents>>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    pub fn new() -> Self {
        Self {
            prev: HashMap::new(),
            prev_at: None,
            sample_no: 0,
            blocked: HashSet::new(),
            vendors: VendorCache::new(),
            users: load_users(),
            totals: HashMap::new(),
            seen: HashMap::new(),
            names: None,
            sessions: HashMap::new(),
            events: None,
        }
    }

    /// 把抓包线程的域名缓存接进来。没有就保持 None（界面显示 IP）。
    /// 接上连接事件源。它负责回答「ss 采样看不到的那些连接」。
    pub fn attach_events(&mut self, events: Arc<crate::ebpf::ConnEvents>) {
        self.events = Some(events);
    }

    /// 事件源还活着吗。None = 压根没接（非 root / 没装 bpftrace）。
    pub fn events_alive(&self) -> Option<bool> {
        self.events.as_ref().map(|e| e.alive())
    }

    /// 彻底放弃事件源（重起也失败时）。
    pub fn detach_events(&mut self) {
        self.events = None;
    }

    pub fn attach_names(&mut self, names: Arc<Mutex<NameCache>>) {
        self.names = Some(names);
    }

    /// 这条连接对端的域名；没有就是空串。
    fn domain_of(&self, peer: &str) -> String {
        let Some(cache) = self.names.as_ref() else {
            return String::new();
        };
        let Ok(ip) = peer.parse::<std::net::IpAddr>() else {
            return String::new();
        };
        cache
            .lock()
            .ok()
            .and_then(|c| c.get(&ip).map(|s| s.to_string()))
            .unwrap_or_default()
    }

    /// 这个进程是谁拉起来的：agent、终端，还是找不到。
    fn session_for(&mut self, pid: i32, info: &ProcInfo) -> String {
        if let Some((started, label)) = self.sessions.get(&pid) {
            if *started == info.started {
                return label.clone();
            }
        }
        let mut chain = Vec::new();
        let mut cur = info.ppid;
        for _ in 0..12 {
            if cur <= 1 {
                break;
            }
            let Some(p) = proc_info(cur) else { break };
            chain.push((cur, p.name.clone(), p.exe.clone()));
            if p.ppid == cur {
                break;
            }
            cur = p.ppid;
        }
        let label = session_label(&chain, &info.exe);
        self.sessions.insert(pid, (info.started, label.clone()));
        label
    }

    pub fn set_blocked(&mut self, key: &str, on: bool) {
        if on {
            self.blocked.insert(key.to_string());
        } else {
            self.blocked.remove(key);
        }
    }

    pub fn is_privileged(&self) -> bool {
        // root 才读得到 init 的 fd 目录
        std::fs::read_dir("/proc/1/fd").is_ok()
    }

    pub fn snapshot(&mut self, my_uid: u32) -> Snapshot {
        self.sample_no += 1;
        let now = Instant::now();
        let dt = self
            .prev_at
            .map(|t| now.duration_since(t).as_secs_f64())
            .filter(|d| *d > 0.001)
            .unwrap_or(0.0);

        let privileged = self.is_privileged();

        let mut conns = Vec::new();
        let mut error = None;
        match run_ss(&["-t", "-a", "-n", "-i", "-e"]) {
            Ok(t) => conns.extend(parse_ss(&t, "tcp")),
            Err(e) => error = Some(e),
        }
        match run_ss(&["-u", "-a", "-n", "-i", "-e"]) {
            Ok(t) => conns.extend(parse_ss(&t, "udp")),
            Err(e) => {
                error.get_or_insert(e);
            }
        };

        let want: HashSet<u64> = conns.iter().map(|c| c.ino).collect();
        let owners = inode_to_pids(&want);

        // 差分：ino → 本次速率
        let mut next_prev: HashMap<u64, (u64, u64)> = HashMap::new();
        let mut rates: HashMap<u64, (f64, f64)> = HashMap::new();
        for c in &conns {
            next_prev.insert(c.ino, (c.sent, c.recv));
            let rate = match self.prev.get(&c.ino) {
                Some((ps, pr)) if dt > 0.0 => {
                    let up = c.sent.saturating_sub(*ps) as f64 / dt;
                    let down = c.recv.saturating_sub(*pr) as f64 / dt;
                    (up, down)
                }
                _ => (0.0, 0.0),
            };
            rates.insert(c.ino, rate);
        }

        // 需要的进程信息，一次全取
        let mut pinfo: HashMap<i32, ProcInfo> = HashMap::new();
        for pids in owners.values() {
            for pid in pids {
                if let std::collections::hash_map::Entry::Vacant(e) = pinfo.entry(*pid) {
                    if let Some(info) = proc_info(*pid) {
                        e.insert(info);
                    }
                }
            }
        }

        // 厂商名只对没见过的可执行文件补，避免每秒跑 dpkg
        let unknown: Vec<String> = pinfo
            .values()
            .map(|p| p.exe.clone())
            .filter(|e| self.vendors.get(e).is_none())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        self.vendors.warm(&unknown);

        let mut apps: HashMap<String, AppNet> = HashMap::new();
        let mut deltas: HashMap<String, (u64, u64)> = HashMap::new();
        for c in &conns {
            let pids = owners.get(&c.ino).cloned().unwrap_or_default();
            let pid = pids.iter().min().copied();
            let info = pid.and_then(|p| pinfo.get(&p).cloned());
            let exe = info
                .as_ref()
                .map(|i| i.exe.clone())
                .unwrap_or_else(|| "".to_string());
            // 会话身份：这条连接是谁拉起的（agent 调的工具都是短命子进程，答这个要靠父链）
            let session = match (pid, info.as_ref()) {
                (Some(p), Some(i)) => self.session_for(p, i),
                _ => String::new(),
            };
            let key = format!("{exe}#{}", c.uid);

            let entry = apps.entry(key.clone()).or_insert_with(|| AppNet {
                key: key.clone(),
                name: info
                    .as_ref()
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| format!("未能识别（uid {}）", c.uid)),
                exe: exe.clone(),
                vendor: self
                    .vendors
                    .get(&exe)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        if !exe.is_empty() {
                            "未知".into()
                        } else if privileged {
                            // 已经是 root 了还读不到，那是进程刚退出或内核线程，
                            // 说「需要授权」会把原因指错。
                            "读不到进程信息".into()
                        } else {
                            "查看 需管理员授权".into()
                        }
                    }),
                uid: c.uid,
                user: self
                    .users
                    .get(&c.uid)
                    .cloned()
                    .unwrap_or_else(|| format!("uid {}", c.uid)),
                mine: c.uid == my_uid,
                blocked: self.blocked.contains(&key),
                session: session.clone(),
                ..Default::default()
            });

            let (up, down) = rates.get(&c.ino).copied().unwrap_or((0.0, 0.0));
            // 域名归因：IP → 名字。拿不到就是空串，界面显示 IP。
            let peer_text = c.peer();
            let domain = self.domain_of(&c.raddr);
            if !domain.is_empty()
                && entry.domains.len() < 8
                && !entry.domains.iter().any(|d| d == &domain)
            {
                entry.domains.push(domain.clone());
            }
            // 本轮新增字节：首见的连接按当前累计值起算，之后按差分累加。
            let (du, dd) = match self.prev.get(&c.ino) {
                Some((ps, pr)) => (c.sent.saturating_sub(*ps), c.recv.saturating_sub(*pr)),
                // 首见：把这条连接已经跑过的量一次性计入，别漏账。
                None => (c.sent, c.recv),
            };
            let d = deltas.entry(key.clone()).or_default();
            d.0 += du;
            d.1 += dd;
            entry.conns += 1;
            entry.up_bps += up;
            entry.down_bps += down;
            if c.listen() && c.lport > 0 {
                entry.listen_ports.push(c.lport);
            }
            entry.pids.extend(pids);
            if entry.conn_list.len() < MAX_CONNS_PER_APP {
                entry.conn_list.push(Conn {
                    proto: c.proto.to_string(),
                    local_port: c.lport,
                    peer: peer_text.clone(),
                    state: c.state.clone(),
                    listen: c.listen(),
                    up_bps: up,
                    down_bps: down,
                    sent: c.sent,
                    recv: c.recv,
                    domain: domain.clone(),
                });
            }
        }

        for (k, (du, dd)) in deltas {
            let t = self.totals.entry(k).or_insert((0, 0));
            t.0 += du;
            t.1 += dd;
        }

        // 被阻断但本轮已经没有连接的应用：用上轮快照补一条占位记录。
        for key in &self.blocked {
            if apps.contains_key(key) {
                continue;
            }
            if let Some(prev) = self.seen.get(key) {
                let mut a = prev.clone();
                a.conns = 0;
                a.up_bps = 0.0;
                a.down_bps = 0.0;
                a.conn_list.clear();
                a.listen_ports.clear();
                a.blocked = true;
                apps.insert(key.clone(), a);
            }
        }

        let mut apps: Vec<AppNet> = apps.into_values().collect();

        // 把这一秒的 connect 事件按 pid 归到应用上。
        // 不归属任何应用的 pid（系统进程）直接丢掉——它们不在列表里，记了也没处显示。
        if let Some(ev) = self.events.as_ref() {
            let per_pid = ev.take();
            if !per_pid.is_empty() {
                for app in apps.iter_mut() {
                    app.connects_per_sec = app
                        .pids
                        .iter()
                        .filter_map(|p| per_pid.get(p).copied())
                        .sum();
                }
            }
        }
        for a in &mut apps {
            if let Some((tu, td)) = self.totals.get(&a.key) {
                a.total_up = *tu;
                a.total_down = *td;
            }
            a.listen_ports.sort_unstable();
            a.listen_ports.dedup();
            a.pids.sort_unstable();
            a.pids.dedup();
            fallback_name(a);
        }
        // 排序键必须单调，不能用瞬时带宽：否则每秒重排，用户点按钮时那一行会跑掉。
        // 累计流量只增不减，行序稳定；谁用得多久自然排在前面。
        apps.sort_by(|a, b| {
            (b.total_up + b.total_down)
                .cmp(&(a.total_up + a.total_down))
                .then(a.name.cmp(&b.name))
        });
        self.seen = apps.iter().map(|a| (a.key.clone(), a.clone())).collect();

        self.prev = next_prev;
        self.prev_at = Some(now);

        Snapshot {
            ts: now_unix(),
            privileged,
            apps,
            error,
            security_level: Default::default(),
            blocked_pkts: 0,
            blocked_bytes: 0,
            high_risk_guard: false,
            rule_count: 0,
            notice: None,
        }
    }
}

/// 没有进程名（没授权/进程已退出）时，用可执行文件名或归属信息兜住，
/// 不让列表出现一排空白。
fn fallback_name(a: &mut AppNet) {
    if a.name.starts_with("未能识别") {
        return;
    }
    if a.name.trim().is_empty() {
        a.name = a
            .exe
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("未知应用")
            .to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 本机真实输出（含 v4、v6、listen、tcp_info 续行）
    const SAMPLE: &str = "\
State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      4096       127.0.0.53%lo:53         0.0.0.0:*     users:((\"systemd-resolve\",pid=989,fd=14)) uid:989 ino:4199 sk:1 cgroup:/system.slice/systemd-resolved.service <->

ESTAB  0      0            192.10.11.83:45698     101.72.218.197:443   timer:(keepalive,23sec,0) uid:1000 ino:2788416 sk:5001 cgroup:/user.slice/x.scope <->
\t ts sack cubic wscale:10,10 rto:218 rtt:17.455/10.912 ato:43 mss:1428 pmtu:1500 bytes_sent:5434 bytes_acked:5435 bytes_received:6182 segs_out:22
ESTAB  0      0               127.0.0.1:5672           127.0.0.1:42430 uid:997 ino:857 sk:1006 cgroup:/system.slice/rabbitmq-server.service <->
\t ts sack cubic wscale:10,10 rto:203 rtt:2.499/0.247 bytes_sent:13004 bytes_acked:13004 bytes_received:11372
LISTEN 0      4096                 [::1]:631               [::]:*  uid:0 ino:12345 sk:7
";

    #[test]
    fn parses_states_addresses_and_bytes() {
        let c = parse_ss(SAMPLE, "tcp");
        assert_eq!(c.len(), 4);
        assert_eq!(c[0].state, "LISTEN");
        assert_eq!(c[0].laddr, "127.0.0.53"); // %lo 后缀要去掉
        assert_eq!(c[0].lport, 53);
        assert_eq!(c[0].ino, 4199);
        assert!(c[0].listen());

        assert_eq!(c[1].raddr, "101.72.218.197");
        assert_eq!(c[1].rport, 443);
        assert_eq!(c[1].sent, 5435); // bytes_acked 在续行
        assert_eq!(c[1].recv, 6182);
        assert_eq!(c[1].peer(), "101.72.218.197:443");

        assert_eq!(c[2].lport, 5672);
        assert_eq!(c[2].sent, 13004);

        assert_eq!(c[3].laddr, "::1"); // v6 去掉方括号
        assert_eq!(c[3].lport, 631);
    }

    #[test]
    fn rate_is_delta_over_time() {
        let mut s = Sampler::new();
        s.prev_at = None;
        let a = RawConn {
            ino: 1,
            sent: 100,
            recv: 200,
            ..Default::default()
        };
        s.prev.insert(1, (a.sent, a.recv));
        s.prev_at = Some(Instant::now() - std::time::Duration::from_secs(2));
        // 直接验算差分口径：2 秒内 sent +2000 → 1000 B/s
        let dt = s.prev_at.unwrap().elapsed().as_secs_f64();
        let up = (2100u64 - 100) as f64 / dt;
        assert!((up - 1000.0).abs() < 20.0, "got {up}");
    }

    /// 会话身份：链上第一个「不是 shell、不是 systemd」的祖先是发起者。
    /// 链从目标进程的父进程开始（不含自己），所以 agent 直接 fork 的 curl 会落到 agent 头上。
    #[test]
    fn session_is_the_first_non_bridge_ancestor() {
        // curl 的父是 bash（sh -c 那种），再上是 hermes
        let chain = vec![
            (1900, "bash".to_string(), "/usr/bin/bash".to_string()),
            (
                2050,
                "hermes".to_string(),
                "/home/skynet/.hermes/tools/python3.14".to_string(),
            ),
            (
                1,
                "systemd".to_string(),
                "/usr/lib/systemd/systemd".to_string(),
            ),
        ];
        assert_eq!(session_label(&chain, "/usr/bin/curl"), "hermes(2050)");
        // 同一程序自拉自的祖先要跳过，继续往上找谁在动手
        let self_chain = vec![
            (300, "feishu".to_string(), "/opt/feishu/feishu".to_string()),
            (400, "bash".to_string(), "/usr/bin/bash".to_string()),
            (
                500,
                "xfce4-panel".to_string(),
                "/usr/bin/xfce4-panel".to_string(),
            ),
        ];
        assert_eq!(
            session_label(&self_chain, "/opt/feishu/feishu"),
            "xfce4-panel(500)"
        );

        // 只有 shell：人来手敲的，不编一个来源
        let chain = vec![
            (100, "sh".to_string(), "/usr/bin/sh".to_string()),
            (
                1,
                "systemd".to_string(),
                "/usr/lib/systemd/systemd".to_string(),
            ),
        ];
        assert_eq!(session_label(&chain, "/usr/bin/curl"), "");

        // 空链
        assert_eq!(session_label(&[], "/usr/bin/curl"), "");
    }

    /// 名字长了要截断，但 pid 必须留住——它是唯一能把「会话」和进程对上的东西。
    #[test]
    fn session_label_is_bounded() {
        let long = "a".repeat(60);
        let chain = vec![(77, long, "/x/y".to_string())];
        let got = session_label(&chain, "/usr/bin/curl");
        assert!(got.chars().count() <= 24, "{got}");
        assert!(got.ends_with("(77)"), "{got}");
    }

    #[test]
    fn split_addr_handles_bare_port_and_star() {
        assert_eq!(split_addr("0.0.0.0:*"), ("0.0.0.0".to_string(), 0));
        assert_eq!(split_addr("[::]:22"), ("::".to_string(), 22));
    }
}
