//! 火柴盒形态：同一个窗口缩到 208×88 时画的东西。
//!
//! **为什么不用第二个 viewport**（这是踩出来的三个坑）：
//! - egui + wgpu 在多 viewport 下字体图集会越界，直接 panic
//!   （`Queue::write_texture` 要写 Y 26..49，目标纹理只有 32 高）；
//! - Wayland 下独立窗口**无法置顶**（协议层没有这个能力），浮窗被任何原生窗口盖住，点不到；
//! - 独立窗口的 `Minimized(false)` 还原也不可靠，切回大窗时可能只剩一片空白。
//!
//! 改成「同一个窗口缩放」之后三个问题一起消失：窗口尺寸在 Wayland 是允许改的
//! （`xdg_toplevel` 的 resize 是标准能力，被限制的只是「定位」）。
//!
//! 这里只负责画。数据由主界面按帧算好交进来，切换动作也由主界面执行。

use egui::{pos2, vec2, Align2, FontId, Painter, Rect, Stroke, Ui};

/// 火柴盒尺寸（逻辑像素）。窗口缩到的大小时刻用它。
pub const W: f32 = 208.0;
pub const H: f32 = 88.0;

/// 右上角两个图标的尺寸与间距：图钉贴最右缘，展开在它左边。
const ICON: f32 = 18.0;
const ICON_GAP: f32 = 4.0;

/// Matrix 配色：黑底、磷光绿、等宽字。
///
/// 只在这块里用，不进 theme：主界面是工程灰，这块是「终端里的眼睛」，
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

pub use mx::{BG as MINI_BG, BORDER as MINI_BORDER};

/// 火柴盒要显示的那几个数。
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

/// 图钉占的方块（贴最右缘）。
pub fn pin_rect(rect: Rect) -> Rect {
    Rect::from_min_size(pos2(rect.right() - ICON, rect.top()), vec2(ICON, ICON))
}

/// 展开图标占的方块（图钉左边）。绘制与热区必须用同一个算法，
/// 差一个像素就「看得到点不着」。
pub fn expand_rect(rect: Rect) -> Rect {
    Rect::from_min_size(
        pos2(rect.right() - ICON * 2.0 - ICON_GAP, rect.top()),
        vec2(ICON, ICON),
    )
}

/// 图钉：一条横帽 + 一根针身 + 一个尖。固定中时在帽两端加两道短竖线，
/// 像钉子被按下去——不用颜色也能分辨状态。
pub fn paint_pin(p: &Painter, rect: Rect, color: egui::Color32, pinned: bool) {
    let c = rect.center();
    let s = Stroke::new(1.2, color);
    // 斜 45°：正立的图钉（横帽 + 竖杆）看起来就是个字母 T，认不出来。
    // 针尖在左下，帽在右上。
    let (ux, uy) = (0.7071, -0.7071);
    let tip = pos2(c.x - 3.6, c.y + 3.6);
    let head = pos2(c.x + 1.8, c.y - 1.8);
    // 针身
    p.line_segment([tip, head], s);
    // 尖：从针尖再延一小段（收成一点）
    p.line_segment([tip, pos2(tip.x - 1.4, tip.y + 1.4)], Stroke::new(1.6, color));
    // 帽：垂直于针身的一条短线
    let (vx, vy) = (0.7071, 0.7071);
    let w = if pinned { 3.4 } else { 2.9 };
    p.line_segment(
        [
            pos2(head.x - vx * w, head.y - vy * w),
            pos2(head.x + vx * w, head.y + vy * w),
        ],
        if pinned { Stroke::new(1.8, color) } else { s },
    );
    // 钉住时再加一道平行短线：像被按进去的第二层帽
    if pinned {
        let off = 1.6;
        p.line_segment(
            [
                pos2(head.x - vx * w + ux * off, head.y - vy * w + uy * off),
                pos2(head.x + vx * w + ux * off, head.y + vy * w + uy * off),
            ],
            Stroke::new(1.2, color),
        );
    }
}

/// 展开图标：中心实心方块 + 四角向外的射线。
///
/// 与标题栏那个「中心块 + 四角角标」是同一套母题：一个是块被四角框住（收进火柴盒），
/// 一个是块向四角扩出去（弹回大窗）。两个都只用方块与直线。
pub fn paint_expand(p: &Painter, rect: Rect, color: egui::Color32) {
    let c = rect.center();
    p.rect_filled(
        Rect::from_center_size(c, vec2(5.0, 5.0)),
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

/// 画火柴盒内容。`rect` 是内容区（已扣掉外边距）。
pub fn paint(
    ui: &mut Ui,
    rect: Rect,
    d: &MiniData,
    expand_hot: bool,
    pin_hot: bool,
    pinned: bool,
) {
    let p = ui.painter();

    // 第一行：上下行两个数（这块存在的理由，字号最大）
    let y1 = rect.top() + 2.0;
    let mut x = rect.left();
    for (label, value, color) in [("↑", d.up_bps, mx::UP), ("↓", d.down_bps, mx::DOWN)] {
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
    let y2 = rect.top() + 24.0;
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

    // 第三行：近 60 秒曲线 + 拦截数。
    // 「最忙」与波形之间用一条暗线分开——这条线原来画在窗顶上，位置不对：
    // 顶上那条是装饰，这里这条是分组，后者才有信息量。
    let sep_y = rect.top() + 38.0;
    p.line_segment(
        [
            pos2(rect.left(), sep_y),
            pos2(rect.right(), sep_y),
        ],
        Stroke::new(1.0, mx::BORDER),
    );
    let wave_rect = Rect::from_min_max(
        pos2(rect.left(), sep_y + 3.0),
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

    // 右上角两个图标：左「弹回大窗」、右「钉住置顶」
    paint_expand(
        p,
        expand_rect(rect),
        if expand_hot { mx::PRIMARY } else { mx::SECONDARY },
    );
    paint_pin(
        p,
        pin_rect(rect),
        // 固定中就是「正在起作用」，用主色；未固定用次要色
        if pinned || pin_hot { mx::PRIMARY } else { mx::SECONDARY },
        pinned,
    );
}

/// 迷你折线。
fn sparkline(p: &Painter, rect: Rect, wave: &[f32]) {
    if rect.width() < 8.0 {
        return;
    }
    if wave.len() < 2 {
        // 还没攒够点：画一条贴底的暗线，让人看出「这里本来有波形、只是现在没流量」，
        // 而不是像少画了一块
        p.line_segment(
            [
                pos2(rect.left(), rect.bottom()),
                pos2(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0, mx::BORDER),
        );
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

/// 拖动落点：拖动起点 + **累计**位移。
///
/// 必须用累计值（egui 的 `drag_delta()`），不能用每帧的 `pointer.delta()` 去累加自己的状态——
/// X11 下 `outer_rect` 不随窗口移动实时更新，读它算位移会拖不动或乱跳。
/// 这个函数是纯的：同一个累计位移反复调用结果相同，不会越拖越偏。
pub fn drag_target(base: egui::Pos2, cumulative: egui::Vec2) -> egui::Pos2 {
    base + cumulative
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
        let got = fit("very-long-application-name-here", 60.0, 10.0);
        assert!(got.ends_with(".."), "要留省略号：{got}");
        assert!(text_width(&got, 10.0) <= 60.0, "截完不能超宽：{got}");
        // 中文按一个字一个字号，不能被当成 ASCII 少算
        let got = fit("微信开发者工具后台常驻进程", 40.0, 10.0);
        assert!(text_width(&got, 10.0) <= 40.0, "中文截断要按字宽：{got}");
    }

    #[test]
    fn short_names_are_untouched() {
        assert_eq!(fit("chrome", 200.0, 10.0), "chrome");
    }

    #[test]
    fn normalize_keeps_shape_and_handles_all_zero() {
        assert_eq!(normalize(&[0.0, 50.0, 100.0, 25.0]), vec![0.0, 0.5, 1.0, 0.25]);
        // 全 0 不能除以 0，也不能画出一条假的平线
        assert_eq!(normalize(&[0.0, 0.0]), vec![0.0, 0.0]);
    }

    /// 同一个累计位移反复算，结果必须一样（防「每帧再加一次 delta」的漂移）。
    #[test]
    fn drag_target_is_idempotent_for_same_cumulative_delta() {
        let base = pos2(100.0, 200.0);
        let cum = vec2(30.0, -12.0);
        let first = drag_target(base, cum);
        let again = drag_target(base, cum);
        assert_eq!(first, again, "同一累计位移不能算出两个位置");
        assert_eq!(first, pos2(130.0, 188.0));
        // 累计位移变大时位置才继续走，不是叠加上一次的结果
        assert_eq!(drag_target(base, vec2(60.0, -12.0)), pos2(160.0, 188.0));
    }

    /// 展开图标的热区必须整个落在窗口内，否则用户点不到那一角。
    #[test]
    fn both_icon_hotspots_sit_inside_the_box() {
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(W, H)).shrink(9.0);
        let e = expand_rect(rect);
        let p = pin_rect(rect);
        assert!(rect.contains_rect(e), "展开图标跑到内容区外了：{e:?}");
        assert!(rect.contains_rect(p), "图钉跑到内容区外了：{p:?}");
        assert!(e.width() >= 16.0 && p.width() >= 16.0, "热区太小不好点");
        // 两个不能重叠，否则点击会串
        assert!(!e.intersects(p), "展开与图钉的热区重叠了：{e:?} / {p:?}");
        // 图钉必须比展开更靠右
        assert!(p.left() >= e.right(), "图钉应该在展开图标的右边");
    }
}
