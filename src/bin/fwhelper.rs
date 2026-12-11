//! fwhelper — 采集 + 拦截端，需要 root。
//!
//! 协议很简单：每秒往 stdout 写一行 JSON 快照；从 stdin 读一行 JSON 命令。
//! 不监听端口、不写数据库、不联网。
//!
//! 用法：
//!   fwhelper --once            打印一份快照就退出（脚本/排障用）
//!   fwhelper --uid 1000        以「屏幕前这个用户」的视角标注我/他人
//!   fwhelper --release         摘掉拦截表、把进程搬回原位（收拾残局）
//!   fwhelper                   正常服务模式（由 fwmon 用 pkexec 拉起）

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
    #[cfg(target_os = "windows")]
    windows::run();
}

// ============================================================================
// Linux：/proc + ss + nftables/cgroup 的完整采集与拦截
// ============================================================================

#[cfg(target_os = "linux")]
mod linux {
    use fwcore::model::{now_unix, Cmd};
    use fwcore::platform::{backend, Backend};
    use std::io::{BufRead, Write};
    use std::sync::mpsc::{channel, Receiver};
    use std::time::Duration;

    const HELPER_LOCK: &str = "/run/skynet-firewall-helper.pid";

    /// 给这些 pid 发 SIGTERM。返回真正发到的个数。
    ///
    /// 只发 TERM 不发 KILL：给应用一个自己收尾的机会（存盘、关连接）。
    /// 不理会信号的进程会留在列表里，用户可以再点一次。
    fn kill_pids(pids: &[i32], expect_exe: &str) -> Result<(usize, usize), String> {
        let mut n = 0;
        let mut skipped = 0;
        for pid in pids {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            // pid 会复用：先确认这个 pid 现在跑的还是不是我们要关的那个程序。
            // 读不到 exe（进程刚退出）就跳过，宁可少关一个，不可错杀。
            match std::fs::read_link(format!("/proc/{pid}/exe")) {
                Ok(p) if p.to_str().map(|s| s == expect_exe).unwrap_or(false) => {}
                _ if expect_exe.is_empty() => {}
                _ => {
                    skipped += 1;
                    continue;
                }
            }
            // 用 kill 命令而不是引 libc：少一个依赖，行为也直白。
            let out = std::process::Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                n += 1;
            }
        }
        Ok((n, skipped))
    }

    /// 采集器的单实例锁：/run 下记 pid，起新的就把旧的请走。
    ///
    /// 为什么不让两个共存：它们各自维护流量基线、各写一份账本 → 数字翻倍；
    /// 还会各自往 cgroup 里迁进程、各自摘 nft 表，互相打架。
    fn claim_helper_slot() -> Result<(), String> {
        if let Ok(text) = std::fs::read_to_string(HELPER_LOCK) {
            if let Ok(old) = text.trim().parse::<i32>() {
                if old > 0 && old != std::process::id() as i32 {
                    // 还活着就请它退出（SIGTERM）。它是采集器，不处理 SIGTERM 也只会直接死，
                    // 少记最后一分钟比让两个采集器同时写账好。
                    let alive = unsafe { libc::kill(old, 0) } == 0;
                    if alive {
                        unsafe { libc::kill(old, libc::SIGTERM) };
                        std::thread::sleep(std::time::Duration::from_millis(400));
                    }
                }
            }
        }
        std::fs::write(HELPER_LOCK, std::process::id().to_string())
            .map_err(|e| format!("无法写采集器锁 {HELPER_LOCK}：{e}"))
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        let arg = |k: &str| {
            args.iter()
                .position(|a| a == k)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };

        if args.iter().any(|a| a == "--release") {
            match fwcore::guard::Guard::recover_from_disk() {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("恢复失败：{e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        let my_uid = arg("--uid")
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| {
                std::env::var("PKEXEC_UID")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .or_else(|| std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
            .unwrap_or_else(fwcore::platform::current_uid);

        // 运维入口：直接把级别落到 nft 上（也用于验证「高级」到底挡了哪些端口）。
        //    fwhelper --set-level low|medium|high
        if let Some(lv) = arg("--set-level") {
            let level = match lv.as_str() {
                "low" => fwcore::model::SecurityLevel::Low,
                "medium" => fwcore::model::SecurityLevel::Medium,
                "high" => fwcore::model::SecurityLevel::High,
                other => {
                    eprintln!("不认识的级别：{other}（low / medium / high）");
                    std::process::exit(1);
                }
            };
            let mut g = fwcore::guard::Guard::new();
            let mut led = fwcore::ledger::Ledger::new(fwcore::ledger::DIR);
            let detail = format!("{}·{}", level.label(), level.desc());
            let target = lv.clone();
            match g.set_level(level) {
                Ok(()) => {
                    println!("安全级别已设为「{}」·{}", level.label(), level.desc());
                    let _ = led.append(&fwcore::ledger::Record::Action {
                        ts: now_unix(),
                        actor: "cli".to_string(),
                        what: "level".to_string(),
                        target,
                        detail,
                        ok: true,
                    });
                }
                Err(e) => {
                    let _ = led.append(&fwcore::ledger::Record::Action {
                        ts: now_unix(),
                        actor: "cli".to_string(),
                        what: "level".to_string(),
                        target,
                        detail,
                        ok: false,
                    });
                    eprintln!("设置失败：{e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        // 单实例：两个采集器同时活着会各记一份账（数字翻倍）、还会互相拆 cgroup 与 nft 表。
        // 界面上「点了拦截」只该有一个执行者。
        if let Err(e) = claim_helper_slot() {
            eprintln!("{e}");
            std::process::exit(1);
        }

        let mut be = backend();

        if args.iter().any(|a| a == "--dump-counters") {
            // 排障用：只读内核记的拦截计数，不建表、不采集——否则自己先把表重建了，
            // 读回来永远是 0，看起来像「计数器不工作」。
            let (p, b) = be.counters();
            println!("packets={p} bytes={b}");
            return;
        }

        // 提权模式才有资格收拾残留（改 nft / 迁 cgroup 都要 root）。
        let stale_notice = if be.is_privileged() {
            fwcore::guard::Guard::recover_if_stale()
        } else {
            None
        };
        if be.is_privileged() {
            fwcore::guard::Guard::claim_pid_file();
        }
        if let Some(msg) = &stale_notice {
            eprintln!("{msg}");
        }

        // 安全级别（默认「中」）在启动时真正落到 nft 上。
        // 没权限时会失败——不能让界面显示某个级别而实际什么都没做。
        let level = be.security_level();
        let guard_notice = if level == fwcore::model::SecurityLevel::Low {
            None
        } else {
            match be.set_security_level(level) {
                Ok(()) => None,
                Err(e) => Some(format!("安全级别（{}）未生效：{e}", level.label())),
            }
        };

        if args.iter().any(|a| a == "--dump-raw") {
            // 排障用：把 ss 解析结果原样打出来，跟 `ss` 的原始输出逐条对账。
            let out = std::process::Command::new("ss")
                .args(["-t", "-a", "-n", "-i", "-e"])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            for c in fwcore::sample::parse_ss(&text, "tcp") {
                if c.recv > 0 || c.sent > 0 {
                    println!(
                        "ino={} lport={} peer={} sent={} recv={}",
                        c.ino,
                        c.lport,
                        c.peer(),
                        c.sent,
                        c.recv
                    );
                }
            }
            return;
        }

        if args.iter().any(|a| a == "--once") {
            let snap = be.snapshot(my_uid);
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).unwrap_or_default()
            );
            return;
        }

        // 命令线程：GUI 关闭管道断开时读端返回 0，这里自然退出。
        let (tx, rx): (_, Receiver<Cmd>) = channel();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                let line = line.trim().to_string();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Cmd>(&line) {
                    Ok(cmd) => {
                        if tx.send(cmd).is_err() {
                            break;
                        }
                    }
                    Err(e) => eprintln!("看不懂的命令：{e}"),
                }
            }
            // stdin 关了 = 界面没了。发一个 Release 让主循环收尾。
            let _ = tx.send(Cmd::Quit);
        });

        let mut out = std::io::stdout();
        // 首帧把残留清理的结果带给界面，别让用户以为规则凭空消失了
        // 残留清理的提示优先，其次才是高危防护没生效的提示
        let mut notice: Option<String> = stale_notice.or(guard_notice);
        // 账本（root 拥有，界面只读）。写不进去不该影响采集，所以全程忽略错误。
        let run_id = now_unix();
        let mut ledger = fwcore::ledger::Ledger::new(fwcore::ledger::DIR);
        let _ = ledger.prune(now_unix(), 14);
        let mut bucket = fwcore::ledger::FlowBucket::new(run_id);
        let mut prev_totals: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        // 外层为什么要带标签：原来 `Cmd::Quit => break` 只跳出内层命令循环，
        // 外层采样循环继续转 —— 界面退出了，root 采集器还活着，一直占着
        // /run/skynet-firewall-helper.pid 和一个 bpftrace 探针。
        // 用户在系统监视器里看到的就是「点了退出，进程还在」。
        'sampling: loop {
            // 先处理命令，再采样，保证「点了阻断」下一帧就生效。
            loop {
                let cmd = match rx.try_recv() {
                    Ok(c) => c,
                    // 没命令：继续采样
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    // 管道断了 = 界面已经不在了，采集器跟着退（界面崩了也不能留后台探针）
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        eprintln!("界面已断开，采集器退出");
                        break 'sampling;
                    }
                };
                // 每个动作都要进账本：谁、对谁、做什么、成没成。
                // 界面上「已阻断」一闪而过，账本里得留得住。
                let (what, target, detail, ok, msg) = match cmd {
                    Cmd::Block { key } => {
                        let snap = be.snapshot(my_uid);
                        let found = snap.apps.iter().find(|a| a.key == key);
                        let pids = found.map(|a| a.pids.clone()).unwrap_or_default();
                        let conns = found.map(|a| a.conn_list.clone()).unwrap_or_default();
                        match be.block(&key, &pids, &conns) {
                            Ok(()) => (
                                "block",
                                key.clone(),
                                format!("{} 个进程，{} 条连接", pids.len(), conns.len()),
                                true,
                                format!("已阻断（{} 个进程）", pids.len()),
                            ),
                            Err(e) => (
                                "block",
                                key.clone(),
                                e.to_string(),
                                false,
                                format!("阻断失败：{e}"),
                            ),
                        }
                    }
                    Cmd::Kill { key, exe } => {
                        let snap = be.snapshot(my_uid);
                        let pids = snap
                            .apps
                            .iter()
                            .find(|a| a.key == key)
                            .map(|a| a.pids.clone())
                            .unwrap_or_default();
                        let (msg, ok) = match kill_pids(&pids, &exe) {
                            Ok((0, 0)) => ("没有可关闭的进程（可能已退出）".to_string(), false),
                            Ok((n, skipped)) if skipped > 0 => (
                                format!("已关闭 {n} 个进程（{skipped} 个 pid 已易主，跳过）"),
                                true,
                            ),
                            Ok((n, _)) => (format!("已向 {n} 个进程发送关闭信号"), true),
                            Err(e) => (format!("关闭进程失败：{e}"), false),
                        };
                        ("kill", key.clone(), exe, ok, msg)
                    }
                    Cmd::Unblock { key } => match be.unblock(&key) {
                        Ok(()) => (
                            "unblock",
                            key.clone(),
                            String::new(),
                            true,
                            "已解除阻断".to_string(),
                        ),
                        Err(e) => (
                            "unblock",
                            key.clone(),
                            e.to_string(),
                            false,
                            format!("解除失败：{e}"),
                        ),
                    },
                    Cmd::SetLevel { level } => {
                        let detail = format!("{}·{}", level.label(), level.desc());
                        match be.set_security_level(level) {
                            Ok(()) => (
                                "level",
                                format!("{level:?}").to_lowercase(),
                                detail,
                                true,
                                format!("安全级别已切到「{}」·{}", level.label(), level.desc()),
                            ),
                            Err(e) => (
                                "level",
                                format!("{level:?}").to_lowercase(),
                                detail,
                                false,
                                format!("切换安全级别失败：{e}"),
                            ),
                        }
                    }
                    Cmd::Release => match be.release() {
                        Ok(()) => (
                            "release",
                            String::new(),
                            String::new(),
                            true,
                            "已全部放行".to_string(),
                        ),
                        Err(e) => (
                            "release",
                            String::new(),
                            e.to_string(),
                            false,
                            format!("全部放行失败：{e}"),
                        ),
                    },
                    Cmd::Quit => {
                        eprintln!("收到退出命令，采集器退出");
                        break 'sampling;
                    }
                };
                notice = Some(msg);
                let _ = ledger.append(&fwcore::ledger::Record::Action {
                    ts: now_unix(),
                    actor: "ui".to_string(),
                    what: what.to_string(),
                    target,
                    detail,
                    ok,
                });
            }

            let mut snap = be.snapshot(my_uid);
            snap.ts = now_unix();
            // 账本：本帧相对上一帧的增量喂进分钟桶（同一分钟只累加，换分钟才落盘）。
            // 首帧只立基线——不然每次重启都把活连接的历史累计记成「这一分钟」的量。
            let deltas = fwcore::ledger::flow_deltas(&mut prev_totals, &snap.apps);
            // 应用退出后把它的基线丢掉，这张表不该只增不减（长跑几周会攒下大量死 key）
            if prev_totals.len() > 64 {
                let live: std::collections::HashSet<String> =
                    snap.apps.iter().map(|a| a.key.clone()).collect();
                prev_totals.retain(|k, _| live.contains(k));
            }
            if let Some(recs) = bucket.push(snap.ts, &deltas) {
                for r in recs {
                    let _ = ledger.append(&r);
                }
            }
            // 命令的结果优先；没有命令结果时保留采集端自己的提示
            //（比如域名识别没起来），否则那条提示会被这里覆盖成空。
            if let Some(n) = notice.take() {
                snap.notice = Some(n);
            }
            if serde_json::to_writer(&mut out, &snap).is_err() {
                break;
            }
            if writeln!(out).is_err() || out.flush().is_err() {
                break; // 界面关了
            }
            std::thread::sleep(Duration::from_millis(1000));
        }

        // 退出前把桶里没落盘的那一分钟冲出去，别丢最后几十秒的账。
        for r in bucket.drain() {
            let _ = ledger.append(&r);
        }
        // 无论是正常退出还是被关掉，都不留规则在系统里。
        let _ = be.release();
        fwcore::guard::Guard::release_pid_file();
        let _ = std::fs::remove_file(HELPER_LOCK);
    }
}

// ============================================================================
// Windows：M1 只观测、不拦截，按同样的 NDJSON 协议每秒输出一份快照
// ============================================================================

#[cfg(target_os = "windows")]
mod windows {
    use fwcore::platform::{backend, Backend};
    use std::time::Duration;

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        let once = args.iter().any(|a| a == "--once");
        let mut be = backend();
        loop {
            let mut snap = be.snapshot(0);
            snap.ts = fwcore::model::now_unix();
            if let Ok(line) = serde_json::to_string(&snap) {
                println!("{line}");
            }
            if once {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
