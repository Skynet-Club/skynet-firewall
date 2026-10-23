//! fwmon — 天网哨兵的主界面。以用户身份运行，采集与拦截交给 fwhelper。

use fwcore::app::Sentinel;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([980.0, 520.0])
            .with_title("天网哨兵 by Skynet.Club"),
        ..Default::default()
    };
    eframe::run_native(
        "天网哨兵 by Skynet.Club",
        options,
        Box::new(|cc| Ok(Box::new(Sentinel::new(cc)))),
    )
}
