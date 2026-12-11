//! fwmon — 天网哨兵的主界面。以用户身份运行，采集与拦截交给 fwhelper。

use fwcore::app::Sentinel;

fn main() -> eframe::Result {
    // 账本查询模式：不开窗口、不抢单实例锁（账本文件是 644，普通用户读得到）。
    // 这是 Linux 独有功能：账本由 root 的 fwhelper 落盘，Windows M1 只有观测后端。
    #[cfg(target_os = "linux")]
    if let Some(code) = linux::ledger_cli() {
        std::process::exit(code);
    }

    // 单实例：已经有窗口在托盘里，就把那个叫回来，自己退出。
    // 不做这一步会起两个 helper 互相拆台（各自迁 cgroup、各自摘表）。
    if !fwcore::tray::claim_single_instance() {
        eprintln!("天网哨兵已在运行，已唤回它的窗口");
        return Ok(());
    }

    let options = eframe::NativeOptions {
        // 显式指定 glow：默认（wgpu）在多 viewport 下会 panic（字体图集越界）
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([980.0, 520.0])
            .with_title("天网哨兵 · Skynet.Club")
            // app_id 要跟 .desktop 的 StartupWMClass 一致，
            // 否则 Dock 里会认成两个不同的程序
            .with_app_id("skynet-firewall")
            // 自己画标题栏：只有这样才能把外链图标放进标题那一行。
            // 代价是拖动、最小化/最大化/关闭都得自己实现（见 app::title_bar）。
            .with_decorations(false),
        ..Default::default()
    };

    let result = eframe::run_native(
        "天网哨兵 · Skynet.Club",
        options,
        Box::new(move |cc| {
            let mut app = Sentinel::new(cc);
            // 托盘拿着 ctx：点菜单自己叫醒界面
            app.attach_tray(fwcore::tray::start(cc.egui_ctx.clone()));
            // 但托盘叫不醒「主窗口已经收起」时的浮窗：没有数据事件就没有重绘，
            // 浮窗会停在最后一帧——显示着几分钟前的数字，比不显示更误导。
            // 所以留一个 1Hz 心跳。代价是窗口全收起时每秒一次 208x88 的重绘。
            {
                let ctx = cc.egui_ctx.clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    ctx.request_repaint();
                });
            }
            Ok(Box::new(app))
        }),
    );

    fwcore::tray::release_single_instance();
    result
}

/// Linux 独有的账本查询 CLI：`fwmon --ledger-top 24h` / `fwmon --ledger-tail 20`。
///
/// 账本在 /var/lib/skynet-firewall/ledger/（root 写、644 可读），所以查历史不需要提权。
#[cfg(target_os = "linux")]
mod linux {
    pub fn ledger_cli() -> Option<i32> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let flag = |name: &str| -> Option<String> {
            args.iter()
                .position(|a| a == name)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let led = fwcore::ledger::Ledger::new(fwcore::ledger::DIR);

        if let Some(span) = flag("--ledger-top") {
            let Some(secs) = parse_span(&span) else {
                println!("看不懂这个时间范围：{span}（用 30m / 24h / 7d，或纯秒数）");
                return Some(2);
            };
            let since = now.saturating_sub(secs);
            let rows = led.top(now, since);
            if rows.is_empty() {
                println!(
                    "{} → {}：账本里没有流量记录。",
                    fwcore::ledger::fmt_time(since),
                    fwcore::ledger::fmt_time(now)
                );
                println!("（采集器要跑满一分钟才会落第一行；也可以先确认 fwhelper 在运行）");
                return Some(0);
            }
            println!(
                "{} → {}，按总量排序：",
                fwcore::ledger::fmt_time(since),
                fwcore::ledger::fmt_time(now)
            );
            println!(
                "{}  {}  {}  {}",
                pad("应用", 24),
                pad_l("上行", 10),
                pad_l("下行", 10),
                pad_l("合计", 11)
            );
            // 同一个程序被两个用户跑（/usr/bin/python3.14 的 1000 与 1001）会在表里出现两行
            // 一模一样的名字，必须把 uid 标出来，否则看着像重复记账。
            let mut name_count: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for (_k, name, _, _) in &rows {
                *name_count.entry(name.as_str()).or_default() += 1;
            }
            let mut total = 0u64;
            for (key, name, up, down) in &rows {
                total += up + down;
                let label = if name_count.get(name.as_str()).copied().unwrap_or(0) > 1 {
                    let uid = key.rsplit('#').next().unwrap_or("?");
                    format!("{name} ({uid})")
                } else {
                    name.clone()
                };
                println!(
                    "{}  {}  {}  {}",
                    pad(&short(&label, 24), 24),
                    pad_l(&human(*up), 10),
                    pad_l(&human(*down), 10),
                    pad_l(&human(up + down), 11)
                );
            }
            println!(
                "{}  {}{}",
                pad("合计", 24),
                " ".repeat(21),
                pad_l(&human(total), 11)
            );
            return Some(0);
        }

        if let Some(n) = flag("--ledger-tail") {
            let n: usize = n.parse().unwrap_or(20).clamp(1, 500);
            let recs = led.tail(now, n);
            if recs.is_empty() {
                println!("账本还是空的。");
                return Some(0);
            }
            for r in recs {
                match r {
                    fwcore::ledger::Record::Action {
                        ts,
                        actor,
                        what,
                        target,
                        detail,
                        ok,
                        ..
                    } => println!(
                        "{}  {}  {:<8} {:<32} {}  {}",
                        fwcore::ledger::fmt_time(ts),
                        if actor == "ui" { "人" } else { "agent" },
                        what,
                        short(&target, 32),
                        if ok { "成功" } else { "失败" },
                        detail
                    ),
                    fwcore::ledger::Record::Flow {
                        ts, name, up, down, ..
                    } => println!(
                        "{}  流量    {:<8} {:<32} ↑{} ↓{}",
                        fwcore::ledger::fmt_time(ts),
                        "flow",
                        short(&name, 32),
                        human(up),
                        human(down)
                    ),
                }
            }
            return Some(0);
        }

        None
    }

    fn parse_span(s: &str) -> Option<u64> {
        let s = s.trim();
        let (num, mul) = match s.chars().last()? {
            'm' => (&s[..s.len() - 1], 60),
            'h' => (&s[..s.len() - 1], 3600),
            'd' => (&s[..s.len() - 1], 86_400),
            _ => (s, 1),
        };
        num.parse::<u64>().ok().map(|n| n * mul)
    }

    fn human(n: u64) -> String {
        const K: f64 = 1024.0;
        let f = n as f64;
        if f < K {
            format!("{n} B")
        } else if f < K * K {
            format!("{:.1} KB", f / K)
        } else if f < K * K * K {
            format!("{:.1} MB", f / (K * K))
        } else {
            format!("{:.2} GB", f / (K * K * K))
        }
    }

    fn short(s: &str, w: usize) -> String {
        if disp_width(s) <= w {
            return s.to_string();
        }
        let mut out = String::new();
        let mut used = 0;
        for c in s.chars() {
            let cw = if is_wide(c) { 2 } else { 1 };
            if used + cw > w - 2 {
                break;
            }
            out.push(c);
            used += cw;
        }
        out.push_str("..");
        out
    }

    fn disp_width(s: &str) -> usize {
        s.chars().map(|c| if is_wide(c) { 2 } else { 1 }).sum()
    }

    fn is_wide(c: char) -> bool {
        matches!(c as u32,
            0x1100..=0x115F | 0x2E80..=0xA4CF | 0xAC00..=0xD7A3 |
            0xF900..=0xFAFF | 0xFE30..=0xFE6F | 0xFF00..=0xFF60 |
            0xFFE0..=0xFFE6 | 0x20000..=0x3FFFD)
    }

    fn pad(s: &str, w: usize) -> String {
        format!("{}{}", s, " ".repeat(w.saturating_sub(disp_width(s))))
    }

    fn pad_l(s: &str, w: usize) -> String {
        format!("{}{}", " ".repeat(w.saturating_sub(disp_width(s))), s)
    }
}
