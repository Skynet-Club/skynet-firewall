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
    /// 上行 / 下行。上行用红（出来的是「我发出去了什么」，最该被注意到），下行用绿。
    pub const UP: Color32 = Color32::from_rgb(0xff, 0x5f, 0x5f);
    pub const DOWN: Color32 = Color32::from_rgb(0x00, 0xe0, 0x5a);
    /// 拦截数：整套绿里唯一的警示色
    pub const ALERT: Color32 = Color32::from_rgb(0xff, 0x4d, 0x4d);
    /// 波形区的底：比窗口底色更绿一档，像示波器/雷达的荧光屏
    pub const WAVE_BG: Color32 = Color32::from_rgb(0x0b, 0x24, 0x12);
    /// 网格：纯黑，压在深绿上就是雷达盘的刻度
    pub const GRID: Color32 = Color32::from_rgb(0x00, 0x00, 0x00);
    /// 上行 / 下行之间的竖分隔线：深绿。
    /// 比盘边（#1b3d24）只亮一点——够看出是分组，又不跳出来抢数字的注意力。
    pub const DIVIDER: Color32 = Color32::from_rgb(0x1c, 0x45, 0x26);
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
    /// 近 60 秒的全机上行，已归一化到 0..=1（与下行**共用**同一个峰值，两条线才可比）
    pub wave_up: Vec<f32>,
    /// 近 60 秒的全机下行，归一化口径同上
    pub wave_down: Vec<f32>,
    /// 生效中的拦截规则数
    pub blocked: u64,
}

/// 第一行两列的固定偏移（相对内容区左边缘）。绘制与测试共用同一组数，
/// 改这里就等于改「数字在哪」，不会出现测试和实际各说各话。
pub const SEP_DX: f32 = 70.0;
pub const DOWN_DX: f32 = SEP_DX + 8.0;
/// 第一行数字与箭头的字号。比正文小一档才「精致」——原来 16px 在这个 88px 高的窗里像个标题。
pub const NUM_SIZE: f32 = 13.5;
const ARROW_SIZE: f32 = 10.5;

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
    let (ux, uy) = (
        std::f32::consts::FRAC_1_SQRT_2,
        -std::f32::consts::FRAC_1_SQRT_2,
    );
    let tip = pos2(c.x - 3.6, c.y + 3.6);
    let head = pos2(c.x + 1.8, c.y - 1.8);
    // 针身
    p.line_segment([tip, head], s);
    // 尖：从针尖再延一小段（收成一点）
    p.line_segment(
        [tip, pos2(tip.x - 1.4, tip.y + 1.4)],
        Stroke::new(1.6, color),
    );
    // 帽：垂直于针身的一条短线
    let (vx, vy) = (
        std::f32::consts::FRAC_1_SQRT_2,
        std::f32::consts::FRAC_1_SQRT_2,
    );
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
    // 视觉尺寸要与图钉对齐：图钉整体跨度约 10px，这里原来射线伸到 0.42×18 ≈ 15px，
    // 两个图标并排时一大一小很扎眼。缩到 0.30×18 ≈ 5.4 的半径，跨度约 11px。
    p.rect_filled(
        Rect::from_center_size(c, vec2(4.0, 4.0)),
        egui::CornerRadius::ZERO,
        color,
    );
    let s = Stroke::new(1.2, color);
    let inner = 3.2;
    let outer = rect.width() * 0.30;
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
pub fn paint(ui: &mut Ui, rect: Rect, d: &MiniData, expand_hot: bool, pin_hot: bool, pinned: bool) {
    let p = ui.painter();

    // 第一行：上行 / 下行两组数。
    //
    // 两组的起点**各自写死**，中间一条竖线分开。原来第二组的 x 是跟着第一组的宽度累加出来的，
    // 所以「200B」变成「1.8M」时整组会往右窜——两秒就跳一次，读不下去。
    // 数字本身是左对齐（跟着箭头长），最多 6 个字符（如 999.9K），不会越过竖线。
    let y1 = rect.top() + 3.0;
    let sep_x = rect.left() + SEP_DX;
    let down_x = rect.left() + DOWN_DX;
    for (x, label, value, color) in [
        (rect.left(), "↑", d.up_bps, mx::UP),
        (down_x, "↓", d.down_bps, mx::DOWN),
    ] {
        // 箭头比数字小一档、往下压 1px，跟数字的视觉中线对齐（等宽字体的上下留白不一样）
        p.text(
            pos2(x, y1 + 1.5),
            Align2::LEFT_TOP,
            label,
            FontId::monospace(ARROW_SIZE),
            color,
        );
        p.text(
            pos2(x + 11.0, y1),
            Align2::LEFT_TOP,
            compact_bps(value),
            FontId::monospace(NUM_SIZE),
            mx::PRIMARY,
        );
    }
    // 竖分隔线：只在这两行数字的高度内，不碰下面的内容
    // 只比数字矮一点：太长就像表格的竖框了
    p.line_segment(
        [pos2(sep_x, y1 + 4.5), pos2(sep_x, y1 + 14.0)],
        Stroke::new(1.0, mx::DIVIDER),
    );

    // 第二行：最忙的应用 + 它的速率
    let y2 = rect.top() + 22.0;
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

    // 拦截数放第二行右端：曲线现在横贯整个下半区，压在上面会看不清
    if d.blocked > 0 {
        let text = format!("拦{}", d.blocked);
        let w = text_width(&text, 9.5);
        let x = rect.right() - w;
        if x > rect.left() + 23.0 + 20.0 {
            p.text(
                pos2(x, y2 + 1.0),
                Align2::LEFT_TOP,
                &text,
                FontId::monospace(9.5),
                mx::ALERT,
            );
        }
    }

    // 第三行：近 60 秒曲线 + 拦截数。
    // 「最忙」与波形之间用一条暗线分开——这条线原来画在窗顶上，位置不对：
    // 顶上那条是装饰，这里这条是分组，后者才有信息量。
    let sep_y = rect.top() + 38.0;
    p.line_segment(
        [pos2(rect.left(), sep_y), pos2(rect.right(), sep_y)],
        Stroke::new(1.0, mx::BORDER),
    );
    // 曲线与分割线同宽（左右都贴到内容区两端），上行红、下行绿，共用同一个峰值刻度
    let wave_rect = Rect::from_min_max(
        pos2(rect.left(), sep_y + 3.0),
        pos2(rect.right(), rect.bottom() - 1.0),
    );
    // 雷达盘：深绿底 + 细密黑网格（每 3px 一格），波形压在最上层。
    //
    // 密度是"3×3 的小格"：格子约 3×3 逻辑像素。这是示波器/雷达盘那种细网纹的感觉，
    // 不再是大格子刻度——格子大了像表格，小了才像屏幕。
    p.rect_filled(wave_rect, egui::CornerRadius::ZERO, mx::WAVE_BG);
    let grid = Stroke::new(1.0, mx::GRID);
    let step = 3.0;
    let mut x = wave_rect.left() + step;
    while x < wave_rect.right() - 0.5 {
        p.line_segment(
            [pos2(x, wave_rect.top()), pos2(x, wave_rect.bottom())],
            grid,
        );
        x += step;
    }
    let mut y = wave_rect.top() + step;
    while y < wave_rect.bottom() - 0.5 {
        p.line_segment(
            [pos2(wave_rect.left(), y), pos2(wave_rect.right(), y)],
            grid,
        );
        y += step;
    }
    // 盘边
    p.rect_stroke(
        wave_rect,
        egui::CornerRadius::ZERO,
        Stroke::new(1.0, mx::BORDER),
        egui::StrokeKind::Inside,
    );

    // 波形在盘内再缩一圈：3px 在 2x 屏上只有 6 物理像素，看着仍然像贴着盘边，
    // 所以放大到 6px（12 物理像素），谷值和峰值都能跟盘边明显分开。
    // 注意这里缩的是**网纹盘**的边，不是小窗口的边框——盘本身离窗体边还有 9px 内容边距。
    let plot = wave_rect.shrink(6.0);
    sparkline(p, plot, &d.wave_down, mx::DOWN);
    sparkline(p, plot, &d.wave_up, mx::UP);

    // 右上角两个图标：左「弹回大窗」、右「钉住置顶」
    paint_expand(
        p,
        expand_rect(rect),
        if expand_hot {
            mx::PRIMARY
        } else {
            mx::SECONDARY
        },
    );
    paint_pin(
        p,
        pin_rect(rect),
        // 固定中就是「正在起作用」，用主色；未固定用次要色
        if pinned || pin_hot {
            mx::PRIMARY
        } else {
            mx::SECONDARY
        },
        pinned,
    );
}

/// 迷你折线。
fn sparkline(p: &Painter, rect: Rect, wave: &[f32], color: egui::Color32) {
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
        p.line_segment([prev, cur], Stroke::new(1.0, color));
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

/// 上下行**共用**一个峰值归一化。
///
/// 两条线画在同一块里，各归一各的就没法比了——上行 1 KB/s 和下行 10 MB/s 都会顶到天花板，
/// 看上去一样高。共用峰值之后，谁大谁小一眼能看出来。
pub fn normalize_pair(up: &[f64], down: &[f64]) -> (Vec<f32>, Vec<f32>) {
    let peak = up
        .iter()
        .chain(down.iter())
        .copied()
        .fold(0.0_f64, f64::max);
    if peak <= 0.0 {
        return (vec![0.0; up.len()], vec![0.0; down.len()]);
    }
    let f = |v: &[f64]| v.iter().map(|x| (x / peak) as f32).collect::<Vec<f32>>();
    (f(up), f(down))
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
    fn normalize_pair_shares_one_scale() {
        // 上行最大 100、下行最大 400 → 共用 400 这个峰值
        let (u, d) = normalize_pair(&[0.0, 100.0], &[200.0, 400.0]);
        assert_eq!(u, vec![0.0, 0.25], "上行不能被自己顶满");
        assert_eq!(d, vec![0.5, 1.0], "下行才是满格的那条");
        // 全 0 不能除以 0，也不能画出假波形
        let (u, d) = normalize_pair(&[0.0, 0.0], &[0.0, 0.0]);
        assert_eq!((u, d), (vec![0.0, 0.0], vec![0.0, 0.0]));
        // 全在上行时，下行应该是零线
        let (u, d) = normalize_pair(&[50.0], &[0.0]);
        assert_eq!((u, d), (vec![1.0], vec![0.0]));
    }

    /// 两列位置是常量，不随数值宽度变化——「数字窜动」的反面就是这条断言。
    #[test]
    fn value_columns_ignore_the_number_width() {
        // 最长会出现的数值（"999.9K" 六个字符）加上箭头，必须还在竖线左边
        for v in [0.0, 999.0, 1234.0, 999_900.0, 9_900_000.0] {
            let w = 11.0 + text_width(&compact_bps(v), NUM_SIZE);
            assert!(
                w < SEP_DX,
                "{v} 的显示宽度 {w} 越过了竖线 {SEP_DX}，两列会打架"
            );
        }
        // 下行从竖线右边 8px 起，也不依赖上行的宽度。
        // 这个间距由 `DOWN_DX = SEP_DX + 8.0` 的定义直接保证，不需要再跑时断言。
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
