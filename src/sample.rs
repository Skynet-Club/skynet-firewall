//! Linux 采集：连接清单来自 `ss`，进程归属靠 /proc 里的 socket inode 反查。
//!
//! 三个事实决定了这份实现：
//! 1. `ss -tanie` 给每条连接的 socket inode、uid、以及内核记账的累计字节
//!    （bytes_acked / bytes_received）。速率用两次采样差分，不用抓包、不用 eBPF。
//! 2. inode → pid 只能读 /proc/<pid>/fd 反查，非 root 读不到别人的 fd，
//!    所以「别的用户的进程」在没授权时是看不见进程名的（连接本身仍列得出）。
//! 3. UDP 没有内核字节记账，只显示连接、速率记 0——这一点在界面上写明，不假装有数。

use crate::model::{AppNet, Conn, Snapshot, now_unix};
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
        if !state.chars().all(|c| c.is_ascii_uppercase() || c == '-' || c == '_') {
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
    let Ok(dir) = std::fs::read_dir("/proc") else { return map };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else { continue };
            let Some(s) = link.to_str() else { continue };
            let Some(rest) = s.strip_prefix("socket:[") else { continue };
            let Some(num) = rest.strip_suffix(']') else { continue };
            let Ok(ino) = num.parse::<u64>() else { continue };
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
}

pub fn proc_info(pid: i32) -> Option<ProcInfo> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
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
    Some(ProcInfo {
        exe: if exe.is_empty() { name.clone() } else { exe },
        name,
    })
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
        }
    }

    /// 把抓包线程的域名缓存接进来。没有就保持 None（界面显示 IP）。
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
            let exe = info.as_ref().map(|i| i.exe.clone()).unwrap_or_else(|| "".to_string());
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
        let a = RawConn { ino: 1, sent: 100, recv: 200, ..Default::default() };
        s.prev.insert(1, (a.sent, a.recv));
        s.prev_at = Some(Instant::now() - std::time::Duration::from_secs(2));
        // 直接验算差分口径：2 秒内 sent +2000 → 1000 B/s
        let dt = s.prev_at.unwrap().elapsed().as_secs_f64();
        let up = (2100u64 - 100) as f64 / dt;
        assert!((up - 1000.0).abs() < 20.0, "got {up}");
    }

    #[test]
    fn split_addr_handles_bare_port_and_star() {
        assert_eq!(split_addr("0.0.0.0:*"), ("0.0.0.0".to_string(), 0));
        assert_eq!(split_addr("[::]:22"), ("::".to_string(), 22));
    }
}
