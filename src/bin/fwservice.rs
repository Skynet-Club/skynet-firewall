//! fwservice — 天网哨兵的 Windows 服务 + 安装/卸载/升级/启停入口。
//!
//! 用法：
//!   fwservice install       安装（注册为 LocalSystem 自动启动；已是管理员直接装，否则弹 UAC）
//!   fwservice upgrade       升级（停旧服务、换二进制重新注册、拉起；保留配置与过滤器）
//!   fwservice uninstall     卸载（停服务、删条目、清 WFP 过滤器）
//!   fwservice start         启动服务
//!   fwservice stop          停止服务
//!   fwservice query         查询状态
//!   fwservice run           服务本体入口（由 SCM 调用）
//!   fwservice console       前台调试运行（不经 SCM）
//!
//! 权限边界：GUI（fwmon）低权限；服务高权限。install/uninstall/start/stop/query
//! 这类一次性管理操作通过 UAC 提权，权限只在那一小段里升高。

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("fwservice 是 Windows 专用（服务化）；Linux 用 fwmon / fwhelper。");
}

#[cfg(target_os = "windows")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args.first().map(|s| s.as_str());

    // 需要管理员权限的管理命令：不是管理员就弹 UAC 重新拉起自己。
    let needs_admin = matches!(
        sub,
        Some("install")
            | Some("uninstall")
            | Some("upgrade")
            | Some("start")
            | Some("stop")
            | Some("query")
    );
    if needs_admin && fwcore::service::ensure_admin_and_rerun(&args) {
        return; // 已以管理员身份重新拉起，本进程结束
    }

    let result = match sub {
        Some("install") => fwcore::service::install().map(|()| "已安装服务".to_string()),
        Some("upgrade") => {
            fwcore::service::upgrade().map(|()| "已升级（配置与过滤器保留）".to_string())
        }
        Some("uninstall") => {
            fwcore::service::uninstall().map(|()| "已卸载（服务与过滤器都清干净）".to_string())
        }
        Some("start") => fwcore::service::start().map(|()| "已启动".to_string()),
        Some("stop") => fwcore::service::stop().map(|()| "已停止".to_string()),
        Some("query") => match fwcore::service::query() {
            Ok(Some(s)) => Ok(format!("服务状态：{}", s.label())),
            Ok(None) => Ok("服务未安装".to_string()),
            Err(e) => Err(e),
        },
        Some("run") => fwcore::service::run_dispatcher().map(|()| "服务已退出".to_string()),
        Some("console") => fwcore::service::run_console().map(|()| "前台运行结束".to_string()),
        _ => {
            eprintln!("用法：fwservice install|upgrade|uninstall|start|stop|query|run|console");
            std::process::exit(2);
        }
    };

    match result {
        Ok(msg) => println!("{msg}"),
        Err(e) => {
            eprintln!("失败：{e}");
            std::process::exit(1);
        }
    }
}
