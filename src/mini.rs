//! 右下角的火柴盒浮窗：余光一瞥就知道这台机器在干什么。
//!
//! 它不是主界面的缩略版，而是回答三个「不看屏幕也该知道」的问题：
//! 现在上行/下行多少、是谁在传、有没有东西被拦着。
//!
//! 用 egui 的第二 viewport（`show_viewport_immediate`）实现，不引新依赖。
//! 注意 Wayland 下合成器可能不给「置顶」和「指定位置」——那属于窗口系统的权限，
//! 不是本程序能决定的，所以第一次显示时给一次位置，之后交给用户拖动。

use egui::{
    pos2, vec2, Align2, Color32, Context, FontId, Frame, Rect, Sense, Stroke, ViewportBuilder,
    ViewportCommand, ViewportId,
};

/// 浮窗尺寸（逻辑像素）。火柴盒比例约 2.2:1。
pub const W: f32 = 208.0;
pub const H: f32 = 88.0;
/// 离屏幕右下角留的空。
const EDGE: f32 = 22.0;
/// 展开图标占的方形区域（右上角）
const EXPAND: f32 = 18.0;

/// Matrix 配色：黑底、磷光绿、等宽字。
///
/// 只在火柴盒里用，不进 theme：主界面是工程灰，这块是「终端里的眼睛」，
/// 两套色板混在一起会互相削味道。
mod mx {
    use egui::Color32;
    pub const BG: Color32 = Color32::from_rgb(0x06, 0x08, 0x06);
    pub const BORDER: Color32 = Color32::from_rgb(0x1b, 0x3d, 0x24);
    /// 主数字：磷光绿
    pub const PRIMARY: Color32 = Color32::from_rgb(0x00, 0xff, 0x6a);
    /// 次要素（应用名、标签）
    pub const SECONDARY: Color32 = Color32::from_rgb(0x33, 0x93, 0x52);
    /// 曲线
    pub const WAVE: Color32 = Color32::from_rgb(0x00, 0xc9, 0x4f);
    /// 上行 / 下行：两个绿要能分开，又不能跳出这套色
    pub const UP: Color32 = Color32::from_rgb(0x6d, 0xff, 0xcb);
    pub const DOWN: Color32 = Color32::from_rgb(0x00, 0xe0, 0x5a);
    /// 拦截数：整套绿里唯一的警示色
    pub const ALERT: Color32 = Color32::from_rgb(0xff, 0x4d, 0x4d);
}

const VIEWPORT: &str = "sentinel-mini";

/// 浮窗自己的 viewport id。拖动、聚焦这类命令必须发给它，
/// 发给默认的 ctx 会落到主窗口上——按钮点了没反应就是这么来的。
fn vid() -> ViewportId {
    ViewportId::from_hash_of(VIEWPORT)
}

/// 浮窗要显示的那几个数。由主界面每帧算好交进来，浮窗自己不去碰快照。
#[derive(Clone, Debug, Default)]
pub struct MiniData {
    pub up_bps: f64,
    pub down_bps: f64,
    /// 当前最忙的应用名（空 = 没有在传的）
    pub top_name: String,
    pub top_bps: f64,
    /// 最忙那个应用是下行更大（true）还是上行更大
    pub top_is_down: bool,
    /// 近 60 秒的全机总速率，已归一化到 0..=1
    pub wave: Vec<f32>,
    /// 生效中的拦截规则数
    pub blocked: u64,
}

/// 浮窗要主程序做的事。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiniAction {
    None,
    /// 点一下 → 唤起主窗口
    ShowMain,
    /// 右键 → 收起来（重启后恢复）
    Hide,
    /// 右键 → 真退出（摘规则）
    Quit,
}

pub struct MiniWindow {
    placed: bool,
    pub visible: bool,
    /// 上一帧要求过「开始拖动」，这一帧才真正发命令。
    ///
    /// 为什么不能同一帧发：egui-winit 处理 `StartDrag` 时有个 `window.has_focus()` 前提
    /// （源码里写着，X11 上不检查会把输入永久抓走），而点浮窗时焦点往往还在别处。
    /// 所以先发 `Focus`，下一帧窗口有焦点了再发 `StartDrag`——一帧 16ms，手感上察觉不到。
    pending_drag: bool,
}

impl Default for MiniWindow {
    fn default() -> Self {
        Self {
            placed: false,
            // 启动只显示大窗：火柴盒是「切过去」的一种模式，不该一开机就同时挂两块。
            // 环境变量不在这里读——Default 必须是确定性的，否则测试会跟着机器环境飘。
            visible: false,
            pending_drag: false,
        }
    }
}

impl MiniWindow {
    /// 启动时是否先亮着。只有 QA 用（`FWMON_QA_MINI=1`），正常运行是切过去才显示。
    pub fn shown_at_start() -> bool {
        std::env::var("FWMON_QA_MINI").ok().as_deref() == Some("1")
    }

    /// 画一帧。返回主程序该处理的动作。
    pub fn show(&mut self, ctx: &Context, d: &MiniData) -> MiniAction {
        if !self.visible {
            return MiniAction::None;
        }
        // 上一帧按下了拖动：现在窗口应该已经有焦点，可以真的开始拖了
        if self.pending_drag {
            self.pending_drag = false;
            ctx.send_viewport_cmd_to(vid(), ViewportCommand::StartDrag);
        }
        let mut action = MiniAction::None;
        // 拖动要在闭包外发：Panel::show 会以可变借用拿走 ctx，
        // 闭包里再碰 ctx 就是「同一份数据一个可变一个不可变」。
        let mut start_drag = false;

        let mut builder = ViewportBuilder::default()
            .with_title("天网哨兵")
            .with_decorations(false)
            .with_always_on_top()
            .with_resizable(false)
            .with_inner_size([W, H]);

        if !self.placed {
            // 只在第一次给位置：之后用户拖到哪就是哪，不能被我们每帧拽回去。
            // 注意单位是 points（不是物理像素），2x 屏上由窗口系统自己换算。
            let mon = ctx.input(|i| {
                i.viewport()
                    .monitor_size
                    .unwrap_or_else(|| vec2(1920.0, 1080.0))
            });
            builder = builder.with_position([mon.x - W - EDGE, mon.y - H - EDGE]);
        }

        ctx.show_viewport_immediate(
            vid(),
            builder,
            |ctx, _class| {
                // Frame 只能套在 Ui 上；在 viewport 闭包里拿到的是 &Context，
                // 所以要经 CentralPanel 拿一个 Ui 出来。
                egui::CentralPanel::default()
                    .frame(
                        Frame::NONE
                            .fill(mx::BG)
                            .stroke(Stroke::new(1.0, mx::BORDER))
                            .inner_margin(egui::Margin::ZERO),
                    )
                    .show(ctx, |ui| {
                        // 整窗都是拖动/点击区（含边缘那 9px），内容再往里缩
                        let full = ui.max_rect();
                        let rect = full.shrink(9.0);
                        // 顶部一条极细的绿线：终端光标的那种「亮着」的感觉
                        ui.painter().line_segment(
                            [pos2(rect.left(), rect.top() - 4.0), pos2(rect.right(), rect.top() - 4.0)],
                            Stroke::new(1.0, mx::BORDER),
                        );
                        // 整块都是可拖可点的：无边框窗口没有标题栏，只能自己给
                        let resp = ui.interact(
                            full,
                            ui.id().with("drag"),
                            Sense::click_and_drag(),
                        );
                        // 右上角那个图标是明确的「切回大窗」入口，单独热区、单独反馈
                        let exp = ui.interact(
                            expand_rect(rect),
                            ui.id().with("expand"),
                            Sense::click(),
                        );
                        if exp.clicked() {
                            action = MiniAction::ShowMain;
                        }
                        if exp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        // FWMON_QA_MINI=1 时打点：分清「事件没到窗口」和「命令发错了」
                        let dbg = std::env::var("FWMON_QA_MINI").ok().as_deref() == Some("1");
                        if resp.drag_started() {
                            if dbg {
                                let f = ui.ctx().input(|i| i.focused);
                                eprintln!("mini: drag_started (focused={f})");
                            }
                            // 先把这个窗口激活（没有焦点的话 StartDrag 会被 egui-winit 丢掉）
                            ui.ctx()
                                .send_viewport_cmd(ViewportCommand::Focus);
                            start_drag = true;
                        }
                        if resp.dragged() && dbg {
                            // QA 诊断：拖动时直接搬窗口（X11 下 OuterPosition 有效，Wayland 无效）。
                            // 窗口能跟着动 = 命令通道正常，问题只在 StartDrag；
                            // 完全不动 = immediate viewport 的命令压根没被处理，得换 deferred。
                            let d = ui.ctx().input(|i| i.pointer.delta());
                            if d != egui::Vec2::ZERO {
                                if let Some(r) = ui.ctx().input(|i| i.viewport().outer_rect) {
                                    let p = r.min + d;
                                    ui.ctx().send_viewport_cmd(ViewportCommand::OuterPosition(p));
                                    eprintln!("mini: drag by OuterPosition -> {p:?}");
                                }
                            }
                        }
                        if resp.clicked() {
                            if dbg {
                                eprintln!("mini: clicked");
                            }
                            action = MiniAction::ShowMain;
                        }
                        resp.context_menu(|ui| {
                            if ui.button("打开主窗口").clicked() {
                                action = MiniAction::ShowMain;
                                ui.close();
                            }
                            if ui.button("隐藏这个浮窗").clicked() {
                                action = MiniAction::Hide;
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("退出天网哨兵").clicked() {
                                action = MiniAction::Quit;
                                ui.close();
                            }
                        });

                        paint(ui, rect, d, exp.hovered());
                    });
            },
        );

        if start_drag {
            // 不在这里发：留到下一帧，等 Focus 生效（见 pending_drag 的说明）
            self.pending_drag = true;
        }

        self.placed = true;
        action
    }
}

/// 展开图标占的方块（窗口右上角）。绘制与热区必须用同一个算法，
/// 差一个像素就会「看得到点不着」。
fn expand_rect(rect: Rect) -> Rect {
    Rect::from_min_size(
        pos2(rect.right() - EXPAND, rect.top()),
        vec2(EXPAND, EXPAND),
    )
}

/// 展开图标：中心实心方块 + 四角向外的射线。
///
/// 与主窗口那个「外框 + 内实心块」是同一套母题：一个是块被框住（收进火柴盒），
/// 一个是块要冲出去（放大成大窗）。两个都只用方块与直线，跟项目里其他手绘图标同一支笔。
fn paint_expand(p: &egui::Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let half = 2.5;
    p.rect_filled(
        Rect::from_center_size(c, vec2(half * 2.0, half * 2.0)),
        egui::CornerRadius::ZERO,
        color,
    );
    let s = Stroke::new(1.2, color);
    let inner = 4.5;
    let outer = rect.width() * 0.42;
    for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
        p.line_segment(
            [
                pos2(c.x + dx * inner, c.y + dy * inner),
                pos2(c.x + dx * outer, c.y + dy * outer),
            ],
            s,
        );
    }
}

/// 画内容。全部手绘定宽，避免布局系统在 200px 里算错行高。
///
/// 全套等宽字体 + 磷光绿：这块是「终端里的眼睛」，不是主界面的一部分。
fn paint(ui: &mut egui::Ui, rect: Rect, d: &MiniData, expand_hot: bool) {
    let p = ui.painter();

    // 第一行：上下行两个数（浮窗存在的理由，字号最大）
    let y1 = rect.top() + 3.0;
    let mut x = rect.left();
    for (label, value, color) in [
        ("↑", d.up_bps, mx::UP),
        ("↓", d.down_bps, mx::DOWN),
    ] {
        p.text(
            pos2(x, y1 + 1.0),
            Align2::LEFT_TOP,
            label,
            FontId::monospace(12.0),
            color,
        );
        let text = compact_bps(value);
        p.text(
            pos2(x + 12.0, y1),
            Align2::LEFT_TOP,
            &text,
            FontId::monospace(16.0),
            mx::PRIMARY,
        );
        x += 12.0 + text_width(&text, 16.0) + 14.0;
    }

    // 第二行：最忙的应用 + 它的速率
    let y2 = rect.top() + 27.0;
    p.text(
        pos2(rect.left(), y2),
        Align2::LEFT_TOP,
        "最忙",
        FontId::monospace(9.5),
        mx::SECONDARY,
    );
    if d.top_name.is_empty() || d.top_bps < 1.0 {
        p.text(
            pos2(rect.left() + 23.0, y2),
            Align2::LEFT_TOP,
            "idle",
            FontId::monospace(10.0),
            mx::SECONDARY,
        );
    } else {
        let arrow = if d.top_is_down { "↓" } else { "↑" };
        let tail = format!("{arrow}{}", compact_bps(d.top_bps));
        let tail_w = text_width(&tail, 10.0);
        let name_room = rect.width() - 23.0 - tail_w - 8.0;
        let name = fit(&d.top_name, name_room, 10.0);
        p.text(
            pos2(rect.left() + 23.0, y2),
            Align2::LEFT_TOP,
            &name,
            FontId::monospace(10.0),
            mx::PRIMARY,
        );
        p.text(
            pos2(rect.right() - tail_w, y2),
            Align2::LEFT_TOP,
            &tail,
            FontId::monospace(10.0),
            mx::SECONDARY,
        );
    }

    // 第三行：近 60 秒曲线 + 拦截数
    let wave_h = 16.0;
    let wave_rect = Rect::from_min_max(
        pos2(rect.left(), rect.bottom() - wave_h),
        pos2(rect.right() - 40.0, rect.bottom() - 1.0),
    );
    sparkline(p, wave_rect, &d.wave);

    if d.blocked > 0 {
        let text = format!("拦{}", d.blocked);
        let w = text_width(&text, 10.0);
        p.text(
            pos2(rect.right() - w, rect.bottom() - 13.0),
            Align2::LEFT_TOP,
            &text,
            FontId::monospace(10.0),
            mx::ALERT,
        );
    }

    // 右上角：切回大窗的图标（悬停时提亮到磷光绿）
    paint_expand(
        p,
        expand_rect(rect),
        if expand_hot { mx::PRIMARY } else { mx::SECONDARY },
    );
}

/// 迷你折线：把 0..=1 的序列画成柱子式的细折线。
fn sparkline(p: &egui::Painter, rect: Rect, wave: &[f32]) {
    if wave.len() < 2 || rect.width() < 8.0 {
        return;
    }
    let step = rect.width() / (wave.len() - 1) as f32;
    let mut prev = pos2(
        rect.left(),
        rect.bottom() - rect.height() * wave[0].clamp(0.0, 1.0),
    );
    for (i, v) in wave.iter().enumerate().skip(1) {
        let cur = pos2(
            rect.left() + step * i as f32,
            rect.bottom() - rect.height() * v.clamp(0.0, 1.0),
        );
        p.line_segment([prev, cur], Stroke::new(1.0, mx::WAVE));
        prev = cur;
    }
}

/// 紧凑速率，火柴盒里容不下 "1.2 MB/s"。
pub fn compact_bps(v: f64) -> String {
    let v = v.max(0.0);
    if v < 1000.0 {
        format!("{v:.0}B")
    } else if v < 1_000_000.0 {
        format!("{:.1}K", v / 1000.0)
    } else if v < 1_000_000_000.0 {
        format!("{:.1}M", v / 1_000_000.0)
    } else {
        format!("{:.2}G", v / 1e9)
    }
}

/// 文本宽度估算：ASCII 0.55×字号、其它（中文）1.0×字号。
/// 跟主界面的口径一致，都是"先算宽度再决定截不截"，不靠字符数。
pub fn text_width(s: &str, size: f32) -> f32 {
    s.chars()
        .map(|c| if c.is_ascii() { 0.55 } else { 1.0 } * size)
        .sum()
}

/// 按像素宽度截断，超出补 `..`（不用全角省略号，定宽列里会错位）。
pub fn fit(s: &str, max_w: f32, size: f32) -> String {
    if text_width(s, size) <= max_w {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0.0;
    for c in s.chars() {
        let cw = if c.is_ascii() { 0.55 } else { 1.0 } * size;
        if w + cw > max_w - text_width("..", size) {
            break;
        }
        out.push(c);
        w += cw;
    }
    out.push_str("..");
    out
}

/// 把一串速率归一化到 0..=1（给 sparkline 用）。全 0 时返回全 0，不画假波形。
pub fn normalize(values: &[f64]) -> Vec<f32> {
    let peak = values.iter().copied().fold(0.0_f64, f64::max);
    if peak <= 0.0 {
        return vec![0.0; values.len()];
    }
    values.iter().map(|v| (v / peak) as f32).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_numbers_stay_short() {
        assert_eq!(compact_bps(0.0), "0B");
        assert_eq!(compact_bps(999.0), "999B");
        assert_eq!(compact_bps(1234.0), "1.2K");
        assert_eq!(compact_bps(1_500_000.0), "1.5M");
        assert_eq!(compact_bps(2.5e9), "2.50G");
        // 负数（理论上不该有）不能画出 "-0.0K" 这种
        assert_eq!(compact_bps(-5.0), "0B");
    }

    #[test]
    fn long_names_are_cut_with_ascii_dots() {
        let wide = "very-long-application-name-here";
        let got = fit(wide, 60.0, 10.0);
        assert!(got.ends_with(".."), "要留省略号：{got}");
        assert!(text_width(&got, 10.0) <= 60.0, "截完不能超宽：{got}");
        // 中文按一个字一个字号，不能被当成 ASCII 少算
        let cn = "微信开发者工具后台常驻进程";
        let got = fit(cn, 40.0, 10.0);
        assert!(text_width(&got, 10.0) <= 40.0, "中文截断要按字宽：{got}");
    }

    #[test]
    fn short_names_are_untouched() {
        assert_eq!(fit("chrome", 200.0, 10.0), "chrome");
    }

    #[test]
    fn normalize_keeps_shape_and_handles_all_zero() {
        let n = normalize(&[0.0, 50.0, 100.0, 25.0]);
        assert_eq!(n, vec![0.0, 0.5, 1.0, 0.25]);
        // 全 0 不能除以 0，也不能画出一条假的平线
        assert_eq!(normalize(&[0.0, 0.0]), vec![0.0, 0.0]);
    }
}
