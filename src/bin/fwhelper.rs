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

use fwcore::model::{Cmd, now_unix};
use fwcore::platform::{Backend, backend};
use std::io::{BufRead, Write};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();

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
        .or_else(|| {
            std::env::var("SUDO_UID")
                .ok()
                .and_then(|s| s.parse().ok())
        })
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
        match g.set_level(level) {
            Ok(()) => println!("安全级别已设为「{}」·{}", level.label(), level.desc()),
            Err(e) => {
                eprintln!("设置失败：{e}");
                std::process::exit(1);
            }
        }
        return;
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
        println!("{}", serde_json::to_string_pretty(&snap).unwrap_or_default());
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
    loop {
        // 先处理命令，再采样，保证「点了阻断」下一帧就生效。
        loop {
            match rx.try_recv() {
                Ok(Cmd::Block { key }) => {
                    let snap = be.snapshot(my_uid);
                    let found = snap.apps.iter().find(|a| a.key == key);
                    let pids = found.map(|a| a.pids.clone()).unwrap_or_default();
                    let conns = found.map(|a| a.conn_list.clone()).unwrap_or_default();
                    match be.block(&key, &pids, &conns) {
                        Ok(()) => notice = Some(format!("已阻断（{} 个进程）", pids.len())),
                        Err(e) => notice = Some(format!("阻断失败：{e}")),
                    }
                }
                Ok(Cmd::Kill { key, exe }) => {
                    let snap = be.snapshot(my_uid);
                    let pids = snap
                        .apps
                        .iter()
                        .find(|a| a.key == key)
                        .map(|a| a.pids.clone())
                        .unwrap_or_default();
                    notice = Some(match kill_pids(&pids, &exe) {
                        Ok((0, 0)) => "没有可关闭的进程（可能已退出）".to_string(),
                        Ok((n, skipped)) if skipped > 0 => {
                            format!("已关闭 {n} 个进程（{skipped} 个 pid 已易主，跳过）")
                        }
                        Ok((n, _)) => format!("已向 {n} 个进程发送关闭信号"),
                        Err(e) => format!("关闭进程失败：{e}"),
                    });
                }
                Ok(Cmd::Unblock { key }) => {
                    notice = Some(match be.unblock(&key) {
                        Ok(()) => "已解除阻断".to_string(),
                        Err(e) => format!("解除失败：{e}"),
                    });
                }
                Ok(Cmd::SetLevel { level }) => {
                    notice = Some(match be.set_security_level(level) {
                        Ok(()) => format!("安全级别已切到「{}」·{}", level.label(), level.desc()),
                        Err(e) => format!("切换安全级别失败：{e}"),
                    });
                }
                Ok(Cmd::Release) => {
                    notice = Some(match be.release() {
                        Ok(()) => "已全部放行".to_string(),
                        Err(e) => format!("全部放行失败：{e}"),
                    });
                }
                Ok(Cmd::Quit) => break,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        }

        let mut snap = be.snapshot(my_uid);
        snap.ts = now_unix();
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

    // 无论是正常退出还是被关掉，都不留规则在系统里。
    let _ = be.release();
    fwcore::guard::Guard::release_pid_file();
}
