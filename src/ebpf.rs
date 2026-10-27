//! eBPF 事件源：补上「每秒扫一次 /proc」看不见的连接。
//!
//! 已经量过的盲区：50 条短连接（200 次 connect，因为域名解析出 4 个地址）×
//! 1 秒采样 20 次 → **一条都没抓到，盲区 200/200**。agent 的请求就是这种几百毫秒的东西。
//!
//! 做法：用 bpftrace 挂 `sys_enter_connect`，按 pid 计数，每秒把增量吐出来。
//! 为什么用 bpftrace 而不是 aya/libbpf-rs：
//!   - 本机没有 clang（aya 的 eBPF 侧要 nightly + clang），bpftrace 已经装好
//!   - 只挂一个 tracepoint，开销可忽略；解析成本是一秒几十行文本
//!   - bpftrace 不在/载不进去时直接降级回 ss 口径，不会让采集器倒下
//!
//! 只统计 AF_INET / AF_INET6：不过滤的话 X11、dbus 的 unix socket connect 会灌进数字里。

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// bpftrace 程序：按 pid 数 connect，每秒打印并清空。
///
/// `print(@map)` 是唯一能用的输出方式——bpftrace 0.25 里 count() 的类型是 `count_t`，
/// 任何 printf 格式符（%d / %llu）都会直接报错退出。
const SCRIPT: &str = r#"
tracepoint:syscalls:sys_enter_connect
{
  $f = ((struct sockaddr *)args->uservaddr)->sa_family;
  if ($f == 2 || $f == 10) { @c[pid] = count(); }
}
interval:s:1 { print(@c); clear(@c); }
"#;

/// bpftrace 的这一行 stderr 是不是真错误。
///
/// `Attached 2 probes` 是正常信息（它打到 stderr），当成错误会在底栏挂一句
/// 「连接事件源不可用」——而事件其实在好好地产出。
pub fn is_error_line(line: &str) -> bool {
    let l = line.trim().to_lowercase();
    if l.is_empty() {
        return false;
    }
    l.starts_with("error")
        || l.contains("error:")
        || l.contains("permission")
        || l.contains("not permitted")
        || l.contains("failed")
        || l.contains("cannot")
        || l.contains("no probes")
}

/// 解析一行 bpftrace 输出：`@c[1234]: 5` → (1234, 5)。
pub fn parse_count_line(line: &str) -> Option<(i32, u64)> {
    let rest = line.trim().strip_prefix("@c[")?;
    let (pid, val) = rest.split_once("]:")?;
    let pid = pid.trim().parse::<i32>().ok()?;
    let val = val.trim().parse::<u64>().ok()?;
    Some((pid, val))
}

/// 连接事件源。`take()` 取走自上次以来的增量。
pub struct ConnEvents {
    per_pid: Arc<Mutex<HashMap<i32, u64>>>,
    note: Arc<Mutex<Option<String>>>,
    /// bpftrace 的 stdout 关了（它挂了/被杀了）。
    ///
    /// 必须显式记这个状态：事件源一死，`take()` 只会安静地返回空，
    /// 界面上的「新建连接」跟着消失——看起来像"这个应用没在连东西"，
    /// 其实是探针没了。上层靠它决定重起还是如实提示。
    dead: Arc<AtomicBool>,
    child: Child,
}

impl ConnEvents {
    /// 起 bpftrace。失败（没装、没权限、载不进去）就返回 None，采集器照旧。
    pub fn spawn() -> Option<Self> {
        let mut child = Command::new("bpftrace")
            .arg("-e")
            .arg(SCRIPT)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;

        let per_pid = Arc::new(Mutex::new(HashMap::<i32, u64>::new()));
        let note = Arc::new(Mutex::new(None::<String>));
        let dead = Arc::new(AtomicBool::new(false));

        if let Some(out) = child.stdout.take() {
            let acc = per_pid.clone();
            let gone = dead.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    if let Some((pid, n)) = parse_count_line(&line) {
                        if let Ok(mut m) = acc.lock() {
                            *m.entry(pid).or_insert(0) += n;
                        }
                    }
                }
                gone.store(true, Ordering::Relaxed);
            });
        }
        if let Some(err) = child.stderr.take() {
            let slot = note.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    // bpftrace 把「Attached 2 probes」这类正常信息也写到 stderr，
                    // 一律当错误就会在底栏挂着「不可用」——而它其实干得好好的。
                    if !is_error_line(l) {
                        continue;
                    }
                    // 只留第一句真正的原因，别让界面被 bpftrace 的唠叨淹没
                    if let Ok(mut n) = slot.lock() {
                        if n.is_none() {
                            *n = Some(format!("连接事件源不可用（{l}）"));
                        }
                    }
                }
            });
        }

        // 起来就死（没权限/内核不支持）时别装作成功
        std::thread::sleep(std::time::Duration::from_millis(300));
        if let Ok(Some(_)) = child.try_wait() {
            return None;
        }

        Some(Self {
            per_pid,
            note,
            dead,
            child,
        })
    }

    /// 取走自上次调用以来的增量（pid → connect 次数）。
    pub fn take(&self) -> HashMap<i32, u64> {
        match self.per_pid.lock() {
            Ok(mut m) => std::mem::take(&mut *m),
            Err(_) => HashMap::new(),
        }
    }

    pub fn note(&self) -> Option<String> {
        self.note.lock().ok().and_then(|n| n.clone())
    }

    /// 还在产出事件吗（stdout 没关）。
    pub fn alive(&self) -> bool {
        !self.dead.load(Ordering::Relaxed)
    }
}

impl Drop for ConnEvents {
    fn drop(&mut self) {
        // 采集器退出时把 bpftrace 一起带走，不留后台探针
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 一分钟滚动窗口：每秒 push 一次，返回最近 60 秒的和。
///
/// 为什么要滚动：单看「这一秒新建了几个连接」抖动太大（一次请求 4 个地址就是 4），
/// 一分钟窗口才读得出「这个应用是不是在不停连东西」。
#[derive(Default)]
pub struct ConnRing {
    slots: std::collections::VecDeque<u64>,
}

impl ConnRing {
    pub fn push(&mut self, n: u64) -> u64 {
        self.slots.push_back(n);
        while self.slots.len() > 60 {
            self.slots.pop_front();
        }
        self.slots.iter().sum()
    }

    pub fn sum(&self) -> u64 {
        self.slots.iter().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bpftrace_count_lines() {
        assert_eq!(parse_count_line("@c[2050]: 4"), Some((2050, 4)));
        assert_eq!(parse_count_line("  @c[688]: 1"), Some((688, 1)));
        assert_eq!(parse_count_line("@c[910198]: 12"), Some((910198, 12)));
    }

    /// bpftrace 的噪音行不能被当成数据（否则 pid 会变成 0、数字会乱）。
    #[test]
    fn ignores_noise_lines() {
        for line in [
            "Attached 2 probes",
            "",
            "@c: 3",
            "@count[1]: 2",
            "@c[x]: 1",
            "@c[1]: ",
        ] {
            assert_eq!(parse_count_line(line), None, "不该解析：{line:?}");
        }
    }

    /// 正常信息不能被当成错误（这个误报在界面上挂了两轮才发现）。
    #[test]
    fn attached_banner_is_not_an_error() {
        assert!(!is_error_line("Attached 2 probes"));
        assert!(!is_error_line(""));
        assert!(!is_error_line("Reading from /sys/kernel/..."));
    }

    #[test]
    fn real_errors_are_detected() {
        for line in [
            "ERROR: kprobe_events probe type not supported",
            "stdin:3:16-48: ERROR: unsupported format specifier",
            "Permission denied",
            "Operation not permitted",
            "failed to load BPF",
            "No probes to attach",
        ] {
            assert!(is_error_line(line), "该认出是错误：{line}");
        }
    }

    #[test]
    fn ring_keeps_one_minute_and_sums() {
        let mut r = ConnRing::default();
        assert_eq!(r.push(4), 4);
        assert_eq!(r.push(0), 4);
        assert_eq!(r.push(1), 5);
        // 灌满一分钟，再加一个就该把最老的挤出去
        for i in 0..57 {
            r.push(i % 2);
        }
        assert_eq!(r.slots.len(), 60);
        let before = r.sum();
        r.push(100);
        assert_eq!(r.slots.len(), 60, "窗口长度固定 60");
        assert!(r.sum() >= 100, "新值要在窗口里");
        assert_ne!(r.sum(), before + 100, "最老的那一秒要被挤掉");
    }
}
