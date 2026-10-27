//! 平台边界。界面与 helper 只依赖 `Backend`，换平台是实现换一个 impl。
//!
//! # 三平台落点（这不是设想，是各自唯一可行的路）
//!
//! | | 观测 | 按应用拦截 |
//! |---|---|---|
//! | Linux（已实现） | `ss -anie` + `/proc/<pid>/fd` 反查 inode | 自建 cgroup + nftables `socket cgroupv2` |
//! | Windows | `GetExtendedTcpTable` / `GetExtendedUdpTable`（含 pid）、`GetPerTcpConnectionEStats` 取字节 | WFP：按 `FwpmFilterAdd` 的 app-id（进程路径）挡住；简易版可用 `netsh advfirewall` 的 `program=` 规则，但只能整程序、不能按用户 |
//! | macOS | `proc_pidinfo` + `sysctl net.inet.tcp.pcblist_n` 取连接与字节，`libproc` 拿进程路径 | 只能走 Network Extension（`NEFilterDataProvider`，需开发者签名 + 系统扩展授权）；`pf` 不支持按进程，按 uid 可以但不合需求 |
//!
//! 结论先说：**Linux 能做成按进程的开关，Windows 能做，macOS 要签名和系统扩展授权，
//! 不是纯代码问题**。所以界面与拦截之间必须隔这一层，别把 Linux 的做法写进界面。

use crate::model::{Conn, SecurityLevel, Snapshot};

pub trait Backend {
    fn snapshot(&mut self, my_uid: u32) -> Snapshot;
    fn is_privileged(&self) -> bool;
    fn block(&mut self, key: &str, pids: &[i32], conns: &[Conn]) -> Result<(), String>;
    fn unblock(&mut self, key: &str) -> Result<(), String>;
    fn release(&mut self) -> Result<(), String>;
    fn set_security_level(&mut self, level: SecurityLevel) -> Result<(), String>;
    fn security_level(&self) -> SecurityLevel;
    /// 内核记的拦截计数（包数, 字节数）
    fn counters(&self) -> (u64, u64);
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::Backend;
    use crate::guard::Guard;
    use crate::model::{Conn, SecurityLevel, Snapshot};
    use crate::sample::Sampler;

    pub struct LinuxBackend {
        sampler: Sampler,
        guard: Guard,
        /// 抓包没起来的原因（域名识别要 CAP_NET_RAW）。第一次快照带给界面，之后不再重复。
        capture_note: Option<String>,
    }

    impl LinuxBackend {
        pub fn new() -> Self {
            let names =
                std::sync::Arc::new(std::sync::Mutex::new(crate::netname::NameCache::default()));
            let mut sampler = Sampler::new();
            // 域名归因靠抓包，只有 root 做得到。失败不影响采集与拦截，只是界面上少一列名字。
            let capture_note = match crate::netname::spawn(names.clone()) {
                Ok(()) => {
                    sampler.attach_names(names);
                    None
                }
                Err(e) => Some(format!("{e}；界面显示 IP，不显示域名")),
            };
            // 连接事件源（bpftrace）：补上每秒扫 ss 看不到的短连接。
            // 起不来就安静降级——界面上的「新建连接」显示 0，其余一切照旧。
            let events_note = match crate::ebpf::ConnEvents::spawn() {
                Some(ev) => {
                    let ev = std::sync::Arc::new(ev);
                    sampler.attach_events(ev.clone());
                    // 起来之后才暴露的错（比如内核不支持这个 tracepoint）也要如实说
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    ev.note()
                }
                None => Some(
                    "连接事件源不可用（需要 root 与 bpftrace）；短连接会漏记".to_string(),
                ),
            };
            Self {
                sampler,
                guard: Guard::new(),
                capture_note: match (capture_note, events_note) {
                    (Some(a), Some(b)) => Some(format!("{a}；{b}")),
                    (a, b) => a.or(b),
                },
            }
        }
    }

    impl Default for LinuxBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Backend for LinuxBackend {
        fn snapshot(&mut self, my_uid: u32) -> Snapshot {
            // 事件源要是挂了（bpftrace 崩了 / 被 kill），短连接会静默变成 0——
            // 看起来像「这个应用没在连东西」，其实是探针没了。这里重起一次。
            if self.sampler.events_alive() == Some(false) {
                match crate::ebpf::ConnEvents::spawn() {
                    Some(ev) => self.sampler.attach_events(std::sync::Arc::new(ev)),
                    None => {
                        self.sampler.detach_events();
                        self.capture_note =
                            Some("连接事件源已退出且无法重起；短连接不再记录".to_string());
                    }
                }
            }
            let mut snap = self.sampler.snapshot(my_uid);

            // 盘上记着、但当前还没生效的规则：应用一出现就立刻拦住。
            // 这就是「关掉界面/重启机器之后拦截还在」的落地方式。
            for key in self.guard.pending() {
                if let Some(a) = snap.apps.iter().find(|a| a.key == key) {
                    let pids = a.pids.clone();
                    let conns = a.conn_list.clone();
                    let _ = self.guard.block(&key, &pids);
                    self.sampler.set_blocked(&key, true);
                    self.guard.kill_established(&conns);
                    if let Some(x) = snap.apps.iter_mut().find(|a| a.key == key) {
                        x.blocked = true;
                    }
                }
            }

            for key in self.guard.blocked_keys() {
                if let Some(a) = snap.apps.iter().find(|a| a.key == key) {
                    // 进程重启后是新 pid，不在受控 cgroup 里，规则对它不生效。
                    // 每轮把它拉回去，阻断才算「一直成立」。
                    let pids = a.pids.clone();
                    self.guard.enforce(&key, &pids);
                }
                if let Some(a) = snap.apps.iter_mut().find(|a| a.key == key) {
                    a.blocked = true;
                }
            }
            // 有规则但应用当前没在跑：补一条占位行，否则用户看不到这条规则、
            // 也就没地方去解除它（这是持久化最容易留下的死角）。
            for key in self.guard.rule_keys() {
                if snap.apps.iter().any(|a| a.key == key) {
                    continue;
                }
                let (exe, uid) = match key.rsplit_once('#') {
                    Some((e, u)) => (e.to_string(), u.parse::<u32>().unwrap_or(0)),
                    None => (key.clone(), 0),
                };
                let name = exe
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("未知应用")
                    .to_string();
                snap.apps.push(crate::model::AppNet {
                    key: key.clone(),
                    name,
                    exe,
                    vendor: "应用未运行".to_string(),
                    uid,
                    user: format!("uid {uid}"),
                    blocked: true,
                    ..Default::default()
                });
            }

            snap.rule_count = self.guard.rule_count();
            snap.security_level = self.guard.level();
            // 旧字段仍给一版：低 = 关，其余 = 开
            snap.high_risk_guard = self.guard.level() != SecurityLevel::Low;
            let (pkts, bytes) = self.guard.read_counters();
            snap.blocked_pkts = pkts;
            snap.blocked_bytes = bytes;
            // 抓包没起来就如实说一次（只在第一帧），别让用户以为域名识别在跑
            if let Some(n) = self.capture_note.take() {
                snap.notice = Some(n);
            }
            snap
        }

        fn is_privileged(&self) -> bool {
            self.sampler.is_privileged()
        }

        fn block(&mut self, key: &str, pids: &[i32], conns: &[Conn]) -> Result<(), String> {
            // 顺序不能反：先上规则把新连接挡住，再断既有的。反过来的话，
            // 断开的一瞬间应用重连会成功，用户会看到「点了阻断还在传」。
            self.guard.block(key, pids)?;
            self.sampler.set_blocked(key, true);
            self.guard.kill_established(conns);
            Ok(())
        }

        fn unblock(&mut self, key: &str) -> Result<(), String> {
            self.guard.unblock(key)?;
            self.sampler.set_blocked(key, false);
            Ok(())
        }

        fn release(&mut self) -> Result<(), String> {
            self.guard.release()
        }

        fn set_security_level(&mut self, level: SecurityLevel) -> Result<(), String> {
            self.guard.set_level(level)
        }

        fn security_level(&self) -> SecurityLevel {
            self.guard.level()
        }

        fn counters(&self) -> (u64, u64) {
            self.guard.read_counters()
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod unsupported {
    //! 别的平台先占位：界面能起来，但采集为空并明确说明，不假装有数据。
    use super::Backend;
    use crate::model::{Conn, SecurityLevel, Snapshot};

    pub struct UnsupportedBackend;

    impl Backend for UnsupportedBackend {
        fn snapshot(&mut self, _my_uid: u32) -> Snapshot {
            Snapshot {
                ts: crate::model::now_unix(),
                privileged: false,
                apps: Vec::new(),
                error: Some("当前平台还没实现采集后端，见 platform.rs 的三平台落点".into()),
                notice: None,
            }
        }
        fn is_privileged(&self) -> bool {
            false
        }
        fn block(&mut self, _key: &str, _pids: &[i32], _conns: &[Conn]) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn unblock(&mut self, _key: &str) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn release(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn set_security_level(&mut self, _level: SecurityLevel) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn security_level(&self) -> SecurityLevel {
            SecurityLevel::Low
        }
        fn counters(&self) -> (u64, u64) {
            (0, 0)
        }
    }
}

#[cfg(target_os = "linux")]
pub fn backend() -> impl Backend {
    linux::LinuxBackend::new()
}

#[cfg(not(target_os = "linux"))]
pub fn backend() -> impl Backend {
    unsupported::UnsupportedBackend
}

/// 用系统默认浏览器打开网址。失败不报错、不阻塞界面——打不开浏览器
/// 不是需要打断用户的错误。
pub fn open_url(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

/// 当前进程的 uid。helper 是 root 跑的，所以要靠参数/SESSION 变量知道「谁在看着屏幕」。
pub fn current_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
