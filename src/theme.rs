//! 视觉层：照搬 PhotoCraft 的语义 token 命名，只保留一个暗色主题
//! （Pro Medium Gray：#535353 面板 / #282828 画布）。
//!
//! 抄的是它的「命名与尺寸」，不是它那 14 套主题——编辑器才需要换肤。

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke,
    TextStyle, Visuals,
};

pub const BG: Color32 = Color32::from_rgb(0x28, 0x28, 0x28);
pub const CHROME: Color32 = Color32::from_rgb(0x3a, 0x3a, 0x3a);
pub const DOCK: Color32 = Color32::from_rgb(0x42, 0x42, 0x42);
pub const ROW: Color32 = Color32::from_rgb(0x31, 0x31, 0x31);
pub const ROW_ALT: Color32 = Color32::from_rgb(0x36, 0x36, 0x36);
pub const ROW_HOVER: Color32 = Color32::from_rgb(0x3f, 0x3f, 0x3f);
pub const ROW_SEL: Color32 = Color32::from_rgb(0x4d, 0x4d, 0x4d);
pub const FIELD: Color32 = Color32::from_rgb(0x45, 0x45, 0x45);
pub const FIELD_BORDER: Color32 = Color32::from_rgb(0x68, 0x68, 0x68);
pub const SEP: Color32 = Color32::from_rgb(0x3e, 0x3e, 0x3e);
pub const TEXT: Color32 = Color32::from_rgb(0xee, 0xee, 0xee);
pub const DIM: Color32 = Color32::from_rgb(0xd4, 0xd4, 0xd4);
pub const FAINT: Color32 = Color32::from_rgb(0xa0, 0xa0, 0xa0);
pub const ACCENT: Color32 = Color32::from_rgb(0x7f, 0xa8, 0xd9);
pub const OK: Color32 = Color32::from_rgb(0x9e, 0xc9, 0xa7);
pub const WARN: Color32 = Color32::from_rgb(0xd9, 0xa4, 0x41);
pub const DANGER: Color32 = Color32::from_rgb(0xd9, 0x7c, 0x7c);

/// 系统里可能存在的 CJK 字体，按优先级。自带字体文件是后面的事（跨平台打包时再内嵌）。
const CJK_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "C:\\Windows\\Fonts\\msyh.ttc",
    "C:\\Windows\\Fonts\\msyh.ttf",
];

pub fn install(ctx: &Context) {
    install_fonts(ctx);

    ctx.all_styles_mut(|style| {
        let mut v = Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = DOCK;
        v.extreme_bg_color = FIELD;
        v.faint_bg_color = ROW_ALT;
        v.override_text_color = Some(TEXT);
        v.selection.bg_fill = ACCENT.gamma_multiply(0.30);
        v.selection.stroke = Stroke::new(1.0, ACCENT);

        v.widgets.noninteractive.bg_fill = DOCK;
        v.widgets.noninteractive.weak_bg_fill = DOCK;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, SEP);
        v.widgets.noninteractive.corner_radius = CornerRadius::same(2);

        v.widgets.inactive.bg_fill = FIELD;
        v.widgets.inactive.weak_bg_fill = FIELD;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, FIELD_BORDER);
        v.widgets.inactive.corner_radius = CornerRadius::same(3);

        v.widgets.hovered.bg_fill = ROW_HOVER;
        v.widgets.hovered.weak_bg_fill = ROW_HOVER;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.hovered.corner_radius = CornerRadius::same(3);

        v.widgets.active.bg_fill = ROW_SEL;
        v.widgets.active.weak_bg_fill = ROW_SEL;
        v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.active.corner_radius = CornerRadius::same(3);

        style.visuals = v;
        style.text_styles = [
            (TextStyle::Small, FontId::proportional(10.5)),
            (TextStyle::Body, FontId::proportional(12.0)),
            (TextStyle::Button, FontId::proportional(12.0)),
            (TextStyle::Heading, FontId::proportional(13.5)),
            (TextStyle::Monospace, FontId::monospace(11.5)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 5.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
    });
}

fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    for path in CJK_CANDIDATES {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let name = "cjk".to_owned();
        fonts.font_data.insert(
            name.clone(),
            std::sync::Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, name.clone());
        // 等宽也要能显示中文，否则版本号旁边的说明会变成方块。
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push(name);
        break;
    }
    // 再补一张含下标/数学符号的拉丁字体垫底：Noto Sans CJK 里没有 U+209A(ₚ)
    // 这类字符，不垫就会渲染成空方块（界面上看着像坏了）。
    const LATIN_FALLBACK: &str = "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf";
    if let Ok(bytes) = std::fs::read(LATIN_FALLBACK) {
        let name = "latin_fallback".to_owned();
        fonts.font_data.insert(
            name.clone(),
            std::sync::Arc::new(FontData::from_owned(bytes)),
        );
        // push 到末尾 = 最后才回退到它，不会抢中文的字形。
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .push(name.clone());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push(name);
    }
    ctx.set_fonts(fonts);
}
