//! fwmon — 天网哨兵的主界面。以用户身份运行，采集与拦截交给 fwhelper。

use fwcore::app::Sentinel;

fn main() -> eframe::Result {
    // 单实例：已经有窗口在托盘里，就把那个叫回来，自己退出。
    // 不做这一步会起两个 helper 互相拆台（各自迁 cgroup、各自摘表）。
    if !fwcore::tray::claim_single_instance() {
        eprintln!("天网哨兵已在运行，已唤回它的窗口");
        return Ok(());
    }



    let options = eframe::NativeOptions {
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
            // 托盘拿着 ctx：点菜单自己叫醒界面，不靠常驻心跳
            app.attach_tray(fwcore::tray::start(cc.egui_ctx.clone()));
            Ok(Box::new(app))
        }),
    );

    fwcore::tray::release_single_instance();
    result
}
