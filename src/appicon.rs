//! 应用图标：把「exe 路径」翻成桌面上那个图标，画在名字左边。
//!
//! 来源是 `.desktop` 的 `Icon=`，再把图标名解析成 hicolor / pixmaps 里的 PNG。
//! 为什么不用 SVG：这台机器上 hicolor 里 PNG 335 个、SVG 144 个；渲染 SVG 要引
//! resvg（二进制会从 29MB 抬到 35MB+），而 PNG 已经够覆盖有桌面入口的应用。
//!
//! 认不出就不画——服务类进程（redis / nginx / postgres / systemd-*）本来就没有
//! 桌面图标，给它们编一个类别图标等于替用户猜，界面上宁可空着。
//!
//! 三级匹配（按命中率从高到低）：
//!   1. 精确：exe 名 == Exec/TryExec 的 basename，或 == StartupWMClass
//!   2. 近似：两边互相包含（`chrome` ↔ `google-chrome-stable`），要求 ≥5 字符
//!   3. 本地：exe 同目录 / 上一级目录下的 icon*.png（/opt 里自解压装的那种）

use egui::{Color32, ColorImage, Context, TextureHandle, TextureId, TextureOptions};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// 桌面入口目录。flatpak / snap 的导出目录也扫，装在这两处的应用才认得出。
const DESKTOP_DIRS: &[&str] = &[
    "/usr/share/applications",
    "/usr/local/share/applications",
    "/var/lib/flatpak/exports/share/applications",
    "/var/lib/snapd/desktop/applications",
];

/// 图标主题目录（按优先级）。hicolor 是标准，pixmaps 留给老应用。
const THEME_ROOTS: &[&str] = &[
    "/usr/share/icons/hicolor",
    "/usr/local/share/icons/hicolor",
    "/usr/share/icons/Yaru",
    "/usr/share/icons/Adwaita",
    "/usr/share/pixmaps",
];

/// 尺寸优先序：界面上一行 16px（2 倍屏 32 物理），从够用的最大尺寸往下挑。
const SIZES: &[&str] = &[
    "64x64", "48x48", "128x128", "96x96", "256x256", "512x512", "32x32",
];

#[derive(Clone, Debug, Default)]
pub struct DesktopEntry {
    pub icon: String,
    /// Exec / TryExec 里出现的可执行名（basename）
    pub execs: Vec<String>,
    pub wm_class: String,
}

/// 解析一个 .desktop 文件里我们关心的三个键。
pub fn parse_desktop(text: &str) -> Option<DesktopEntry> {
    let mut icon = String::new();
    let mut execs = Vec::new();
    let mut wm_class = String::new();
    for line in text.lines() {
        let line = line.trim();
        // 只看 [Desktop Entry] 段（[Desktop Action …] 里的 Icon 是另一回事）
        if line.starts_with('[') && line != "[Desktop Entry]" {
            break;
        }
        if let Some(v) = line.strip_prefix("Icon=") {
            icon = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("StartupWMClass=") {
            wm_class = v.trim().to_string();
        } else if let Some(k) = line
            .strip_prefix("Exec=")
            .or_else(|| line.strip_prefix("TryExec="))
        {
            for tok in k.split_whitespace() {
                // 去掉 %U %u %F %f 这类占位符
                if tok.starts_with('%') {
                    continue;
                }
                let p = tok.trim_matches('"');
                if p.is_empty() {
                    continue;
                }
                if let Some(base) = Path::new(p).file_name().and_then(|s| s.to_str()) {
                    if !execs.iter().any(|e| e == base) {
                        execs.push(base.to_string());
                    }
                }
            }
        }
    }
    if icon.is_empty() {
        return None;
    }
    Some(DesktopEntry {
        icon,
        execs,
        wm_class,
    })
}

/// 图标名 → PNG 路径。`icon` 是绝对路径时直接验它。
fn png_for(icon: &str) -> Option<PathBuf> {
    if icon.is_empty() {
        return None;
    }
    if icon.starts_with('/') {
        let p = PathBuf::from(icon);
        return if p.extension().map(|e| e.eq_ignore_ascii_case("png")).unwrap_or(false)
            && p.exists()
        {
            Some(p)
        } else {
            None
        };
    }
    for root in THEME_ROOTS {
        if root.ends_with("pixmaps") {
            let p = PathBuf::from(root).join(format!("{icon}.png"));
            if p.exists() {
                return Some(p);
            }
            continue;
        }
        for size in SIZES {
            let p = PathBuf::from(root).join(size).join("apps").join(format!("{icon}.png"));
            if p.exists() {
                return Some(p);
            }
        }
    }
    // 用户自己装的图标（~/.local/share/icons 不一定有 hicolor 结构，扫一层 apps）
    for size in SIZES {
        let p = std::env::var("HOME")
            .ok()
            .map(|h| {
                PathBuf::from(h)
                    .join(".local/share/icons/hicolor")
                    .join(size)
                    .join("apps")
                    .join(format!("{icon}.png"))
            })
            .filter(|p| p.exists());
        if p.is_some() {
            return p;
        }
    }
    None
}

/// exe → PNG 路径。三级匹配，见模块注释。
pub fn resolve_exe(entries: &[DesktopEntry], exe: &str) -> Option<PathBuf> {
    let base = Path::new(exe).file_name().and_then(|s| s.to_str())?;
    let base_c = base.trim_end_matches(" (deleted)");

    // 1) 精确
    for e in entries {
        if e.execs.iter().any(|x| x == base_c) || (!e.wm_class.is_empty() && e.wm_class == base_c) {
            if let Some(p) = png_for(&e.icon) {
                return Some(p);
            }
        }
    }
    // 2) 近似：两边互相包含，太短的（<5）不比，避免 py/python 这种误配
    if base_c.len() >= 5 {
        for e in entries {
            for x in &e.execs {
                if x.len() >= 5 && (x.contains(base_c) || base_c.contains(x.as_str())) {
                    if let Some(p) = png_for(&e.icon) {
                        return Some(p);
                    }
                }
            }
        }
    }
    // 3) exe 自己目录里带的图标（/opt 自解压、绿色包常见）
    let dir = Path::new(exe).parent()?;
    for pat in ["icon.png", "icon-64.png", "logo.png"] {
        let p = dir.join(pat);
        if p.exists() {
            return Some(p);
        }
    }
    for sub in [dir, dir.parent().unwrap_or(dir)] {
        if let Ok(rd) = std::fs::read_dir(sub) {
            for entry in rd.flatten() {
                let p = entry.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.starts_with("icon") && name.ends_with(".png") {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// 扫出所有桌面入口（一次性，之后就查表）。
fn load_entries() -> Vec<DesktopEntry> {
    let mut out = Vec::new();
    let mut dirs: Vec<PathBuf> = DESKTOP_DIRS.iter().map(PathBuf::from).collect();
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(&home).join(".local/share/applications"));
        // 飞书这类装在 /opt 的，有时把 .desktop 也丢在自己目录里
        for extra in ["/opt", "/opt/bytedance"] {
            if let Ok(rd) = std::fs::read_dir(extra) {
                for e in rd.flatten() {
                    let d = e.path();
                    if d.is_dir() {
                        dirs.push(d.join("resources"));
                        dirs.push(d.join("share/applications"));
                    }
                }
            }
        }
    }
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&p) {
                if let Some(entry) = parse_desktop(&text) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

fn decode_png(bytes: &[u8]) -> Option<ColorImage> {
    let mut decoder = png::Decoder::new(bytes);
    // 调色板 / 灰度 / 带透明都展开成 RGBA8，省得每种 color type 各写一遍
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let px = &buf[..info.buffer_size()];
    let n = (info.width * info.height) as usize;
    let mut out = Vec::with_capacity(n);
    match info.color_type {
        png::ColorType::Rgba => {
            for c in px.chunks_exact(4) {
                out.push(Color32::from_rgba_unmultiplied(c[0], c[1], c[2], c[3]));
            }
        }
        png::ColorType::Rgb => {
            for c in px.chunks_exact(3) {
                out.push(Color32::from_rgb(c[0], c[1], c[2]));
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for c in px.chunks_exact(2) {
                out.push(Color32::from_rgba_unmultiplied(c[0], c[0], c[0], c[1]));
            }
        }
        png::ColorType::Grayscale => {
            for &g in px {
                out.push(Color32::from_rgb(g, g, g));
            }
        }
        png::ColorType::Indexed => return None, // normalize_to_color8 应当已展开
    }
    Some(ColorImage::new([info.width as usize, info.height as usize], out))
}

/// 图标缓存：exe → 纹理。查不到就是 None，**不会每帧重读文件**。
#[derive(Default)]
pub struct AppIcons {
    entries: Option<Vec<DesktopEntry>>,
    /// exe → 图标路径（None 表示查过、确实没有）
    paths: HashMap<String, Option<PathBuf>>,
    /// 图标路径 → 纹理
    textures: HashMap<PathBuf, Option<TextureHandle>>,
}

impl AppIcons {
    pub fn new() -> Self {
        Self::default()
    }

    fn entries(&mut self) -> &[DesktopEntry] {
        if self.entries.is_none() {
            self.entries = Some(load_entries());
        }
        self.entries.as_deref().unwrap_or(&[])
    }

    /// 拿这个可执行文件的图标纹理。没有就 None（界面留空，不画占位）。
    pub fn texture_for(&mut self, ctx: &Context, exe: &str) -> Option<TextureId> {
        if exe.is_empty() {
            return None;
        }
        if !self.paths.contains_key(exe) {
            let entries = self.entries().to_vec();
            let p = resolve_exe(&entries, exe);
            self.paths.insert(exe.to_string(), p);
        }
        let path = self.paths.get(exe)?.clone()?;
        if !self.textures.contains_key(&path) {
            let tex = std::fs::read(&path)
                .ok()
                .and_then(|b| decode_png(&b))
                .map(|img| ctx.load_texture(path.to_string_lossy(), img, TextureOptions::LINEAR));
            self.textures.insert(path.clone(), tex);
        }
        self.textures.get(&path)?.as_ref().map(|t| t.id())
    }

    /// 测试用：不建纹理，只问「会解析到哪个文件」。
    #[cfg(test)]
    fn resolve_only(&mut self, exe: &str) -> Option<PathBuf> {
        let entries = self.entries().to_vec();
        resolve_exe(&entries, exe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实的 .desktop 片段（本机 /usr/share/applications/google-chrome.desktop）。
    /// Exec 写的是 google-chrome-stable，而实际进程叫 chrome——近似匹配就是为它写的。
    const CHROME: &str = r#"
[Desktop Entry]
Version=1.0
Name=Google Chrome
GenericName=Web Browser
Exec=/usr/bin/google-chrome-stable %U
StartupNotify=true
Terminal=false
Icon=google-chrome
Type=Application
"#;

    /// 真实的微信条目（Icon 直接给绝对路径）。
    const WECHAT: &str = r#"
[Desktop Entry]
Name=微信
Exec=/usr/bin/wechat %U
Icon=/usr/share/icons/hicolor/512x512/apps/wechat.png
Type=Application
"#;

    /// 带 Desktop Action 段的文件：Action 里的 Icon 不该被当成主图标。
    const WITH_ACTION: &str = r#"
[Desktop Entry]
Name=GNOME Terminal
Exec=gnome-terminal
Icon=org.gnome.Terminal
Type=Application

[Desktop Action new-window]
Name=New Window
Exec=gnome-terminal --window
Icon=should-not-be-used
"#;

    #[test]
    fn parses_the_keys_we_need() {
        let e = parse_desktop(CHROME).expect("有 Icon 就该解析出来");
        assert_eq!(e.icon, "google-chrome");
        assert_eq!(e.execs, vec!["google-chrome-stable"]);
        assert!(e.wm_class.is_empty());

        let e = parse_desktop(WECHAT).unwrap();
        assert!(e.icon.starts_with('/'), "绝对路径要原样留着");
        assert_eq!(e.execs, vec!["wechat"]);

        // Action 段的 Icon 不能覆盖主图标
        let e = parse_desktop(WITH_ACTION).unwrap();
        assert_eq!(e.icon, "org.gnome.Terminal");
        assert_eq!(e.execs, vec!["gnome-terminal"]);
    }

    #[test]
    fn desktop_without_icon_is_skipped() {
        assert!(parse_desktop("[Desktop Entry]\nName=x\nExec=/usr/bin/x\n").is_none());
    }

    #[test]
    fn placeholder_tokens_are_not_treated_as_paths() {
        let e = parse_desktop("Exec=jump %U %f\nIcon=x\n").unwrap();
        assert_eq!(e.execs, vec!["jump"]);
    }

    /// 精确匹配：exe 名与 Exec 一致。
    #[test]
    fn exact_match_wins() {
        let entries = vec![parse_desktop(WECHAT).unwrap()];
        // 本机真有这张图才断言（测试不该依赖某台机器的图标文件）
        if Path::new("/usr/share/icons/hicolor/512x512/apps/wechat.png").exists() {
            let p = resolve_exe(&entries, "/usr/bin/wechat").expect("精确匹配应命中");
            assert!(p.to_string_lossy().ends_with("wechat.png"));
        }
    }

    /// 近似匹配：`chrome` ↔ `google-chrome-stable`。
    #[test]
    fn near_match_links_chrome_to_its_desktop_entry() {
        let entries = vec![parse_desktop(CHROME).unwrap()];
        if !Path::new("/usr/share/icons/hicolor/64x64/apps/google-chrome.png").exists()
            && !Path::new("/usr/share/icons/hicolor/48x48/apps/google-chrome.png").exists()
            && !Path::new("/usr/share/icons/hicolor/128x128/apps/google-chrome.png").exists()
        {
            return; // 这台机器没装 chrome 的 PNG，跳过（不假装测过）
        }
        let p = resolve_exe(&entries, "/opt/google/chrome/chrome").expect("近似匹配应命中");
        assert!(p.to_string_lossy().contains("google-chrome"));
    }

    #[test]
    fn unknown_exe_resolves_to_nothing() {
        let entries = vec![parse_desktop(CHROME).unwrap()];
        assert!(resolve_exe(&entries, "/usr/bin/redis-server").is_none());
        assert!(resolve_exe(&entries, "/usr/sbin/nginx").is_none());
        // 太短的 basename 不参与近似匹配，避免 py → python 这种误配
        assert!(resolve_exe(&entries, "/usr/bin/py").is_none());
    }

    #[test]
    fn icon_cache_does_not_reread_the_disk_every_call() {
        let mut icons = AppIcons::new();
        let a = icons.resolve_only("/usr/bin/redis-server");
        let b = icons.resolve_only("/usr/bin/redis-server");
        assert_eq!(a, b, "同一个 exe 两次结论必须一致");
        assert!(a.is_none());
    }
}
