//! 界面：联网进程的实时表 + 每个应用的心电波形 + 拦截开关。
//!
//! 排版纪律（跟机库一致）：所有列定宽、数字右对齐、等宽字体。数值从 9 B/s 涨到
//! 900 MB/s 时列不能动——否则整张表每秒都在抖，看着累还容易点错。

use crate::model::{human_bytes, human_rate, AppNet, Cmd, Conn, SecurityLevel, Snapshot};
#[cfg(not(target_os = "linux"))]
use crate::platform::Backend;
use crate::theme;
use egui::{
    pos2, vec2, Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2,
    Rect, RichText, Sense, Stroke, StrokeKind, Ui,
};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Child, ChildStdin};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::mpsc::Receiver;
#[cfg(target_os = "linux")]
use std::sync::mpsc::TryRecvError;
use std::time::Duration;

/// 波形点数 = 60，一秒一个点，正好一分钟满格。
const WAVE_LEN: usize = 60;

// 定宽列。波形列吃剩余宽度（窗口缩放时只有它变），其余列宽一分不动，
/// 这样数值从 9 B/s 涨到 900 MB/s 也不会有任何一列位移。
const C_NAME: f32 = 168.0;
const C_VENDOR: f32 = 108.0;
/// 84 才放得下「memcached」这类长用户名；72 会截成「memcache」，少个字母比截断更误导。
const C_USER: f32 = 84.0;
const C_PORT: f32 = 72.0;
const C_UP: f32 = 76.0;
const C_DOWN: f32 = 76.0;
const C_BW: f32 = 86.0;
const PAD_L: f32 = 10.0;
const ROW_H: f32 = 32.0;

// 总览右端的读数块：竖排三行，宽高都写死。
// 宽度固定 = 图标那一列和数值右端都不会随数字位数移动；高度固定 = 三行永远在同一处。
/// 92 = 图标列 21（「峰值」两字）+ 最长数值 38 + 单位区 30，再留 3px 缝。
/// 宽一多，图标和数字之间就空出一大截——这才是「icon 太靠左」的根源。
const RATE_BLOCK_W: f32 = 92.0;
/// 行距。13 时三行挤成一块，26 让每行都有呼吸。
const RATE_LINE_H: f32 = 26.0;
/// 单位区固定宽度：B/s 与 MB/s 都占这么宽，换单位时数字不会被推走。
const SLOT_UNIT: f32 = 30.0;

/// 灯熄灭时的颜色：深灰。不亮的时候它就只是一个小圆点，不参与表达方向。
const LAMP_OFF: Color32 = Color32::from_rgb(0x45, 0x45, 0x45);

/// 方向灯的脉冲宽度（毫秒）。数据每秒来一次，所以节奏就是「一秒一滴」；
/// 亮得短（约三分之一秒）才像二极管，亮满一秒就变成常亮指示灯了。
const BLINK_MS: f32 = 380.0;

// 连接终端的 Matrix 配色：黑底荧光绿。三档亮度区分「数据 / 端口 / 状态」，
// 全用同一档会糊成一片，全是亮绿又刺眼。
const MATRIX: Color32 = Color32::from_rgb(0x1a, 0xf0, 0x5a);
const MATRIX_DIM: Color32 = Color32::from_rgb(0x0c, 0x9a, 0x3a);
const MATRIX_BG: Color32 = Color32::from_rgb(0x07, 0x10, 0x0a);
const MATRIX_TAB_ON: Color32 = Color32::from_rgb(0x10, 0x2e, 0x1b);

/// 列表的排序方式。Flow 是采集端给的顺序（按累计流量），也是默认。
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum SortBy {
    #[default]
    Flow,
    Name,
    Rate,
}

/// 终端里连接的排序依据：按上行还是按下行。
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum ConnSort {
    Up,
    #[default]
    Down,
}

/// 连接区当前看的是哪一组。
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum ConnTab {
    #[default]
    Tcp,
    Udp,
}

/// 除波形外的固定占位。
fn fixed_width() -> f32 {
    C_NAME + C_VENDOR + C_USER + C_PORT + C_UP + C_DOWN + C_BW + PAD_L
}

/// 波形宽度 = 剩余空间。窄窗口下变窄、宽窗口下封顶 280，绝不挤掉别的列。
fn wave_width(avail: f32) -> f32 {
    (avail - fixed_width()).clamp(56.0, 280.0)
}

pub struct Sentinel {
    helper: Option<Helper>,
    /// Windows / macOS：不经过 helper，直接调平台 Backend 的 snapshot。
    /// Linux 上恒为 None（走 helper 的 NDJSON 通道）。
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    backend: Option<Box<dyn crate::platform::Backend>>,
    snap: Snapshot,
    waves: HashMap<String, Wave>,
    selected: Option<String>,
    status: String,
    /// 详情卡是否展开。右上角的叉关掉它，列表就占满整宽。
    detail_open: bool,
    /// 「关闭进程」的二次确认：(应用 key, 到期时刻)。3 秒内不再点就失效。
    kill_confirm: Option<(String, std::time::Instant)>,
    /// 采集器挂了之后的自动重连：下次尝试时刻与已试次数（退避用）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    reconnect_at: Option<std::time::Instant>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    reconnect_tries: u32,
    /// 上次成功启动时是否用了提权，重连时沿用。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    last_elevate: bool,
    /// 搜索词：匹配应用名 / 厂商 / 用户名（大小写不敏感）。
    query: String,
    /// 只显示当前有流量的（速率 > 0）
    only_active: bool,
    /// 只显示别人用户开的
    only_others: bool,
    /// 标题里的域名这一刻是否被悬停（用来决定它的颜色）
    link_hot: bool,
    /// 终端连接列表按哪个方向排（底栏那对箭头切换）
    conn_sort: ConnSort,
    /// 列表按什么排序（点表头切换；Flow 是采集端给的顺序）
    sort_by: SortBy,
    /// 「带宽」排序冻结下来的顺序：key → 点表头那一刻的带宽。
    /// 排序键必须单调，否则每秒重排，用户点按钮时那一行已经移位了
    /// （本项目踩过：点击落到了已经移到该位置的其他行）。
    rate_order: HashMap<String, f64>,
    last_snap_ts: u64,
    /// 最近一次操作的结果，显示在底部，别让人猜「点下去到底成没成」。
    notice: Option<(String, Color32)>,
    /// 用户自己点过/按过方向键选行之后，就不再自动跟第一行。
    user_picked: bool,
    /// QA 用：固定选中某个应用名（不设就走「跟第一行」）。
    pinned: Option<String>,
    /// 全机合计流量。跟每个应用各存一份不同：这里是所有应用求和，
    /// 画成表头上方那条总览波形。
    total: Wave,
    /// 连接区当前页签（tcp / udp）。
    conn_tab: ConnTab,
    /// 托盘菜单发来的命令。None = 没有托盘（桌面不支持 SNI / Shell_NotifyIcon）。
    tray: Option<crate::tray::Tray>,
    /// 真的要退出（来自托盘菜单）。关窗口默认只是收到托盘。
    quitting: bool,
    /// QA：到这个时刻自动隐藏一次用户界面（FWMON_QA_HIDE=秒数）
    qa_hide_at: Option<std::time::Instant>,
    /// QA：`FWMON_QA_MINI=1` 时到这个时刻收成火柴盒形态（延后几秒，让窗口先稳定，
    /// 否则量到的外框还是窗口刚创建时的值）。走的是和标题栏按钮同一条 enter_mini。
    qa_box_at: Option<std::time::Instant>,
    /// QA：火柴盒形态下到点自动切回大窗（走的是和点图标同一条 leave_mini）
    qa_back_at: Option<std::time::Instant>,
    /// QA：`FWMON_QA_QUIT=<秒>` 到点走托盘退出的同一条路径（量退出耗时、抓卡住的栈）。
    qa_quit_at: Option<std::time::Instant>,
    /// 标题栏左侧的应用图标。第一次画时解码，之后复用同一个纹理。
    icon_tex: Option<egui::TextureHandle>,
    /// 上行灯 / 下行灯最近一次「看到数据」的时刻。None = 这段时间没动过。
    up_blink: Option<std::time::Instant>,
    down_blink: Option<std::time::Instant>,
    /// QA：把灯钉在某个亮度上（FWMON_QA_BLINK=0.3~1），静态截图才能核对灯长什么样。
    /// 0 = 正常行为，按真实数据闪。
    blink_fixed: f32,
    /// 底栏安全级别滑块显示的值：拖动时先改这里，等服务端回显再对齐。
    level_view: SecurityLevel,
    /// 刚下发、还没回显的级别。
    level_pending: Option<SecurityLevel>,
    /// 最近一次动滑块的时刻——3 秒内底栏左侧显示这一档的说明。
    level_hint_at: Option<std::time::Instant>,
    /// QA：钉住档位时让那句说明一直显示，静态截图才截得到。
    qa_hold_hint: bool,
    /// 当前是不是火柴盒形态（同一个窗口缩到 208×88）。
    mini_mode: bool,
    /// 进火柴盒之前的大窗尺寸，切回来时还原。
    big_size: Option<egui::Vec2>,
    /// 进火柴盒之前的窗口外框位置：缩小时按它的右下角对齐，弹回时也回到原位。
    big_outer: Option<egui::Rect>,
    /// 火柴盒是否钉在最上层（右上角图钉）。默认钉住——小窗就是拿来余光看的，被盖住就没意义。
    mini_pinned: bool,
    /// 火柴盒自己维护的窗口位置。X11 下 `outer_rect` 不会随窗口移动实时更新，
    /// 光靠它算位移会拖不动/乱跳，所以位置由我们记着。
    mini_pos: Option<egui::Pos2>,
    /// 上一帧按下了拖动，这一帧发 StartDrag。
    /// 为什么要隔一帧：egui-winit 处理 `StartDrag` 时有 `window.has_focus()` 前提，
    /// 而图钉（置顶）打开后窗口往往不在焦点上；先发 `Focus`，下一帧它才真的开始拖。
    mini_drag_pending: bool,
    /// 每个应用「最近 60 秒新建了多少连接」的滚动窗口。
    /// 单看一秒抖动太大（一次请求要连 4 个地址就是 4），一分钟窗口才读得出趋势。
    conn_rings: std::collections::HashMap<String, crate::ebpf::ConnRing>,
}

/// 用户点关闭时该怎么处理
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseAction {
    /// 摘规则、退采集器、真的结束进程
    Exit,
    /// 收进托盘，采集和拦截继续
    Hide,
}

#[derive(Default)]
struct Wave {
    up: Vec<f64>,
    down: Vec<f64>,
}

/// 推一个采样点，滚出窗口的丢掉。每个应用和全机合计共用这一个口径。
fn push_point(w: &mut Wave, up: f64, down: f64) {
    w.up.push(up);
    w.down.push(down);
    if w.up.len() > WAVE_LEN {
        let cut = w.up.len() - WAVE_LEN;
        w.up.drain(..cut);
    }
    if w.down.len() > WAVE_LEN {
        let cut = w.down.len() - WAVE_LEN;
        w.down.drain(..cut);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Helper {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
}

impl Helper {
    #[cfg(target_os = "linux")]
    fn spawn(privileged: bool, my_uid: u32) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let helper = exe
            .parent()
            .map(|d| d.join("fwhelper"))
            .ok_or("找不到 helper 路径")?;
        if !helper.exists() {
            return Err(format!("找不到 {}", helper.display()));
        }

        let mut cmd = if privileged {
            // Wayland 下 root 连不上显示服务，所以只有采集器提权，界面始终是用户身份。
            let mut c = Command::new("pkexec");
            c.arg(&helper).arg("--uid").arg(my_uid.to_string());
            c
        } else {
            let mut c = Command::new(&helper);
            c.arg("--uid").arg(my_uid.to_string());
            c
        };

        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动采集器失败：{e}"))?;

        let stdout = child.stdout.take().ok_or("采集器无输出")?;
        let stdin = child.stdin.take().ok_or("采集器无输入")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self { child, stdin, rx })
    }

    fn send(&mut self, cmd: &Cmd) -> Result<(), String> {
        let line = serde_json::to_string(cmd).map_err(|e| e.to_string())?;
        writeln!(self.stdin, "{line}").map_err(|e| format!("给采集器发命令失败：{e}"))?;
        self.stdin.flush().map_err(|e| e.to_string())
    }
}

impl Sentinel {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let pinned = std::env::var("FWMON_SELECT").ok().filter(|s| !s.is_empty());
        // QA：FWMON_QA_LEVEL=low|medium|high 把底栏滑块钉在某一档并显示它的说明。
        // 静态截图才核得了（拖动是活的）。只改显示，不动内核规则。
        // QA：FWMON_QA_MINI=1 时开局就是火柴盒形态（用来验证切换，不用人点按钮）
        let qa_box = std::env::var("FWMON_QA_MINI").ok().as_deref() == Some("1");
        // QA：FWMON_QA_QUIT=<秒> 到点走托盘退出的同一条路径
        let qa_quit_at = std::env::var("FWMON_QA_QUIT")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .map(|secs| std::time::Instant::now() + std::time::Duration::from_secs_f32(secs));
        let qa_level = match std::env::var("FWMON_QA_LEVEL").ok().as_deref() {
            Some("low") => Some(SecurityLevel::Low),
            Some("high") => Some(SecurityLevel::High),
            Some("medium") => Some(SecurityLevel::Medium),
            _ => None,
        };
        let (helper, backend, status, last_elevate, snap) = Self::platform_launch();
        Self {
            pinned,
            helper,
            backend,
            snap,
            waves: HashMap::new(),
            selected: None,
            status,
            detail_open: true,
            kill_confirm: None,
            reconnect_at: None,
            reconnect_tries: 0,
            last_elevate,
            query: String::new(),
            only_active: false,
            only_others: false,
            link_hot: false,
            conn_sort: ConnSort::default(),
            sort_by: SortBy::default(),
            rate_order: HashMap::new(),
            last_snap_ts: 0,
            notice: None,
            user_picked: false,
            total: Wave::default(),
            conn_tab: ConnTab::default(),
            tray: None,
            quitting: false,
            qa_box_at: qa_box
                .then(|| std::time::Instant::now() + std::time::Duration::from_secs(4)),
            qa_back_at: None,
            qa_quit_at,
            qa_hide_at: std::env::var("FWMON_QA_HIDE")
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .map(|secs| {
                    std::time::Instant::now() + std::time::Duration::from_secs_f64(secs.max(0.0))
                }),
            icon_tex: None,
            up_blink: None,
            down_blink: None,
            blink_fixed: std::env::var("FWMON_QA_BLINK")
                .ok()
                .and_then(|s| s.parse::<f32>().ok())
                .filter(|v| (0.0..=1.0).contains(v) && *v > 0.0)
                .unwrap_or(0.0),
            // 旋钮钉住显示：pump 里会用服务端的级别覆盖 level_view，
            // 只有 level_pending 非空才不覆盖。旋钮不发命令，内核不受影响。
            level_view: qa_level.unwrap_or_default(),
            level_pending: qa_level,
            level_hint_at: qa_level.map(|_| std::time::Instant::now()),
            qa_hold_hint: qa_level.is_some(),
            conn_rings: std::collections::HashMap::new(),
            mini_mode: false,
            big_size: None,
            big_outer: None,
            mini_pinned: true,
            mini_pos: None,
            mini_drag_pending: false,
        }
    }

    /// 测试用：不连采集器，直接塞一份快照进来跑帧。
    #[cfg(test)]
    pub(crate) fn for_test(snap: Snapshot) -> Self {
        Self {
            helper: None,
            backend: None,
            snap,
            waves: HashMap::new(),
            selected: None,
            status: String::new(),
            detail_open: true,
            kill_confirm: None,
            reconnect_at: None,
            reconnect_tries: 0,
            last_elevate: false,
            query: String::new(),
            only_active: false,
            only_others: false,
            link_hot: false,
            conn_sort: ConnSort::default(),
            sort_by: SortBy::default(),
            rate_order: HashMap::new(),
            last_snap_ts: 0,
            notice: None,
            user_picked: false,
            pinned: None,
            total: Wave::default(),
            conn_tab: ConnTab::default(),
            tray: None,
            quitting: false,
            // 测试里不读环境变量：同一份代码要跑出同样的行为
            qa_hide_at: None,
            qa_box_at: None,
            qa_back_at: None,
            qa_quit_at: None,
            icon_tex: None,
            up_blink: None,
            down_blink: None,
            // 测试里不读环境变量：同一份代码要跑出同样的行为
            blink_fixed: 0.0,
            level_view: SecurityLevel::default(),
            level_pending: None,
            level_hint_at: None,
            qa_hold_hint: false,
            conn_rings: std::collections::HashMap::new(),
            // 测试基线：不是火柴盒形态（大窗）。关窗行为的断言只看这个字段。
            mini_mode: false,
            big_size: None,
            big_outer: None,
            mini_pinned: true,
            mini_pos: None,
            mini_drag_pending: false,
        }
    }

    /// 托盘起好了，把命令通道接进来。
    pub fn attach_tray(&mut self, tray: Option<crate::tray::Tray>) {
        self.tray = tray;
    }

    /// 关窗口该干什么。有托盘就收进去，没托盘只能退出——
    /// 否则用户关了窗口却找不到任何入口回来。
    fn close_action(&self) -> CloseAction {
        // 浮窗在的时候，关主窗口**一律**只是收起。
        //
        // 原来的判断是「没有托盘就当成真退出」——在浮窗出现之前这是对的（没托盘就没办法把窗口叫回来）。
        // 但浮窗本身就是「哨兵还在跑」的可见证据，此时点 × 却把整个防护关掉，等于骗人。
        // 真要退出：浮窗右键 →「退出天网哨兵」，或托盘菜单，或 Ctrl+Q。
        if self.quitting {
            CloseAction::Exit
        } else if self.tray.is_some() || self.mini_mode {
            CloseAction::Hide
        } else {
            CloseAction::Exit
        }
    }

    /// 处理托盘菜单与「第二个实例叫你」的信号。
    /// 火柴盒要显示的数据。全部从已有状态取：`self.total` 是全机波形，`self.snap.apps` 是当前应用。
    fn mini_data(&self) -> crate::mini::MiniData {
        let up_now = self.total.up.last().copied().unwrap_or(0.0);
        let down_now = self.total.down.last().copied().unwrap_or(0.0);
        // 最忙那个只看真在传的（≥1 B/s），否则 30 个应用里会挑出个 0.4 B/s 的当"最忙"
        let top = self
            .snap
            .apps
            .iter()
            .filter(|a| a.bps() >= 1.0)
            .max_by(|a, b| a.bps().total_cmp(&b.bps()));
        // 上下行共用峰值归一化：各归一各的会让 1 KB/s 和 10 MB/s 都顶到天花板，没法比
        let (wave_up, wave_down) = crate::mini::normalize_pair(&self.total.up, &self.total.down);
        crate::mini::MiniData {
            up_bps: up_now,
            down_bps: down_now,
            top_name: top.map(|a| a.name.clone()).unwrap_or_default(),
            top_bps: top.map(|a| a.bps()).unwrap_or(0.0),
            top_is_down: top.map(|a| a.down_bps >= a.up_bps).unwrap_or(true),
            wave_up,
            wave_down,
            blocked: self.snap.rule_count as u64,
        }
    }

    /// 收成火柴盒：**同一个窗口**缩到 208×88。
    ///
    /// 为什么不用第二个窗口（三条都是踩出来的）：
    /// - Wayland 下独立窗口不能定位、不能置顶（协议层没有这两个能力），会被任何原生窗口盖住；
    /// - egui + wgpu 在多 viewport 下字体图集会越界，直接 panic；
    /// - 独立窗口的 `Minimized(false)` 还原不可靠，切回大窗时可能只剩空白。
    ///   缩放同一个窗口之后，这三个问题一起消失——窗口尺寸在 Wayland 是允许改的。
    fn enter_mini(&mut self, ctx: &egui::Context) {
        if self.mini_mode {
            return;
        }
        let outer = ctx.input(|i| i.viewport().outer_rect);
        self.big_outer = outer;
        self.big_size = ctx.input(|i| i.viewport().inner_rect.map(|r| r.size()));
        self.mini_mode = true;
        eprintln!(
            "收进火柴盒：缩到 {}x{}，原外框 {:?}",
            crate::mini::W,
            crate::mini::H,
            outer.map(|r| (r.min.x, r.min.y, r.width(), r.height()))
        );
        // 必须先放宽最小尺寸：启动时 min 是 980×520，不放开缩不到 208×88
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
            crate::mini::W,
            crate::mini::H,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::MaxInnerSize(egui::vec2(
            crate::mini::W,
            crate::mini::H,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
            crate::mini::W,
            crate::mini::H,
        )));
        // 右下角对齐：缩完把窗口挪到「原外框右下角 − 新尺寸」。
        // 不动位置的话，合成器会保持左上角，小窗看起来贴在大窗的左上角。
        //
        // `outer_rect` 可能拿不到（X11 下窗口在移动过之前不报位置），这时按屏幕右下角兜底——
        // 总之不能原地缩小，那样用户看到的永远是"缩到了左上"。
        let target = match outer {
            Some(r) => egui::pos2(r.max.x - crate::mini::W, r.max.y - crate::mini::H),
            None => {
                let mon = ctx.input(|i| {
                    i.viewport()
                        .monitor_size
                        .unwrap_or_else(|| egui::vec2(1920.0, 1080.0))
                });
                eprintln!("收进火柴盒：拿不到窗口位置，按屏幕右下角兜底");
                egui::pos2(mon.x - crate::mini::W - 22.0, mon.y - crate::mini::H - 22.0)
            }
        };
        eprintln!("收进火柴盒：挪到 ({}, {})", target.x, target.y);
        self.mini_pos = Some(target);
        ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(target));
        if self.mini_pinned {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                egui::WindowLevel::AlwaysOnTop,
            ));
        }
    }

    /// 从火柴盒弹回大窗。
    fn leave_mini(&mut self, ctx: &egui::Context) {
        if !self.mini_mode {
            return;
        }
        self.mini_mode = false;
        let size = self.big_size.unwrap_or(egui::vec2(1180.0, 720.0));
        eprintln!("弹回大窗：窗口还原到 {}x{}", size.x, size.y);
        ctx.send_viewport_cmd(egui::ViewportCommand::MaxInnerSize(egui::vec2(
            10000.0, 10000.0,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
            980.0, 520.0,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
        // 弹回原位：小窗贴着右下角，不同时挪回去会变成「大窗出现在右下角」
        if let Some(r) = self.big_outer {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(r.min));
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        // 大窗不该钉在最上层
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
            egui::WindowLevel::Normal,
        ));
    }

    /// 火柴盒形态下的一帧：只画那三行。
    fn draw_mini(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        if self.mini_drag_pending {
            self.mini_drag_pending = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        let data = self.mini_data();
        let mut back = false;
        let mut drag_pending = false;
        let mut moved_to: Option<egui::Pos2> = None;
        egui::CentralPanel::no_frame()
            .frame(
                Frame::NONE
                    .fill(crate::mini::MINI_BG)
                    .stroke(Stroke::new(1.0, crate::mini::MINI_BORDER)),
            )
            .show(ui, |ui| {
                let full = ui.max_rect();
                let rect = full.shrink(9.0);
                // 无边框小窗没有标题栏，整块都可拖
                let drag = ui.interact(
                    full,
                    ui.id().with("mini_drag"),
                    if self.mini_pinned {
                        Sense::hover()
                    } else {
                        Sense::click_and_drag()
                    },
                );
                // 拖动：自己搬窗口四个理由——
                //   `ViewportCommand::StartDrag` 有 `has_focus()` 前提，图钉（置顶）一开就拿不到焦点，
                //   命令被静默丢弃，表现是「钉住之后拖不动」；
                //   而 `outer_rect` 在 X11 下不随窗口移动实时更新，拿它算位移会拖不动或乱跳。
                // 所以用「拖动起点 + 累计位移」：起点自己记，位移用 egui 给的累积值。
                // 钉住 = 位置锁定：此时整窗不响应拖动（Sense::hover 而不是 click_and_drag），
                // 想挪位置先点图钉解开。这样"钉住"就有了明确的物理含义，
                // 而不是一个只管层级、拖一下就跑掉的开关。
                // 未钉住时的拖动交给窗口系统（xdg_toplevel.move / _NET_WM_MOVERESIZE）。
                //
                // 自己搬窗口不行：窗口一移动，指针相对窗口的位置马上变了，egui 认为指针已经
                // 离开控件、drag 当场中断——表现就是「拖不动」或者「动一下就撒手」。
                // StartDrag 由窗口系统 grab 指针，没有这个问题；唯一的前提是窗口要有焦点，
                // 所以先发 Focus，下一帧再发 StartDrag（见 draw_mini 开头）。
                if drag.drag_started() && self.mini_pinned {
                    eprintln!("钉子钉着，拖动被禁用（先点右上角图钉解开）");
                }
                if drag.drag_started() && !self.mini_pinned {
                    eprintln!("拖动开始");
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                    drag_pending = true;
                }
                if drag.drag_stopped() {
                    eprintln!(
                        "拖动结束，窗口位置 {:?}",
                        ui.ctx().input(|i| i.viewport().outer_rect).map(|r| r.min)
                    );
                    // 记下系统挪到的位置，下次进入火柴盒前做基准
                    if let Some(r) = ui.ctx().input(|i| i.viewport().outer_rect) {
                        moved_to = Some(r.min);
                    }
                }
                let exp = ui.interact(
                    crate::mini::expand_rect(rect),
                    ui.id().with("expand"),
                    Sense::click(),
                );
                if exp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if exp.clicked() {
                    eprintln!("火柴盒：点了右上角的展开图标");
                    back = true;
                }
                let pin = ui.interact(
                    crate::mini::pin_rect(rect),
                    ui.id().with("pin"),
                    Sense::click(),
                );
                if pin.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if pin.clicked() {
                    self.mini_pinned = !self.mini_pinned;
                    eprintln!("火柴盒：置顶{}", if self.mini_pinned { "开" } else { "关" });
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                            if self.mini_pinned {
                                egui::WindowLevel::AlwaysOnTop
                            } else {
                                egui::WindowLevel::Normal
                            },
                        ));
                }
                // 键盘兜底：小窗有焦点时按 Esc 也能回去
                if ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)) {
                    eprintln!("火柴盒：按了 Esc");
                    back = true;
                }
                crate::mini::paint(
                    ui,
                    rect,
                    &data,
                    exp.hovered(),
                    pin.hovered(),
                    self.mini_pinned,
                );
            });
        if drag_pending {
            self.mini_drag_pending = true;
        }
        if let Some(p) = moved_to {
            self.mini_pos = Some(p);
        }
        if back {
            self.leave_mini(&ctx);
        }
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        use crate::tray::TrayCmd;

        // 另一个实例启动时发的 SIGUSR1：把窗口叫回来
        if crate::tray::take_wake() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        // 先把命令收出来，别在持有 self.tray 借用的时候调 &mut self 的方法
        let mut cmds = Vec::new();
        if let Some(tray) = self.tray.as_ref() {
            if let Some(rx) = tray.receiver() {
                for _ in 0..8 {
                    match rx.try_recv() {
                        Ok(c) => cmds.push(c),
                        Err(_) => break,
                    }
                }
            }
        }
        for cmd in cmds {
            match cmd {
                TrayCmd::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayCmd::Quit => self.quit_from_tray(ctx),
            }
        }
    }

    /// 走托盘「退出」的同一串动作：退出测时、抓栈定位都靠这条路径。
    /// 提成方法是为了 QA 旋钮能原样复用，不复制一份逻辑出来。
    fn quit_from_tray(&mut self, ctx: &egui::Context) {
        eprintln!("退出：开始（发 Release/Quit，再关窗口）");
        let t0 = std::time::Instant::now();
        self.quitting = true;
        self.shutdown();
        eprintln!("退出：命令已发给采集器，用时 {:?}", t0.elapsed());
        // 先注销托盘再关窗口：D-Bus 上的 SNI 名字不清掉，桌面的运行点会一直留着
        crate::tray::shutdown_tray();
        // Windows 的图标挂在 Tray 句柄上，drop 掉它 Shell_NotifyIcon 才会摘图标。
        self.tray = None;
        eprintln!("退出：托盘已处理，用时 {:?}", t0.elapsed());
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        eprintln!("退出：已发 Close，用时 {:?}", t0.elapsed());
    }

    /// 真退出：摘规则、退采集器。关窗口（收到托盘）不走这里。
    fn shutdown(&mut self) {
        if let Some(h) = self.helper.as_mut() {
            let _ = h.send(&Cmd::Release);
            let _ = h.send(&Cmd::Quit);
        }
    }

    pub fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.pump(&ctx);
        self.expire_blink();
        self.try_reconnect();
        // QA：到点走托盘「退出」的同一条路径，用来量退出耗时、抓卡住的栈
        if let Some(at) = self.qa_quit_at {
            if std::time::Instant::now() >= at {
                self.qa_quit_at = None;
                self.quit_from_tray(&ctx);
            }
        }
        // QA：到点自动切回，验证「火柴盒 → 大窗」这条路径
        if let Some(at) = self.qa_back_at {
            if std::time::Instant::now() >= at {
                self.qa_back_at = None;
                eprintln!("QA：到点自动切回大窗");
                self.leave_mini(&ctx);
            }
        }
        // 火柴盒形态：只画那三行，其余区块一律不画
        if self.mini_mode {
            self.draw_mini(ui);
            return;
        }
        self.handle_keys(ui);
        self.title_bar(ui);
        self.top_bar(ui);
        self.bottom_bar(ui);
        self.detail(ui);
        egui::CentralPanel::no_frame()
            .frame(Frame::NONE.fill(theme::BG))
            .show(ui, |ui| self.table(ui));
        // 放在最后：这层拖拽把手要盖在内容之上才收得到边缘的按下
        self.resize_edges(ui);
        // 灯在闪就按 60fps 重绘（不然脉冲会跳格），不闪时 4fps 足够，省电
        let ms = if self.up_blink.is_some() || self.down_blink.is_some() {
            16
        } else {
            250
        };
        ctx.request_repaint_after(Duration::from_millis(ms));
    }

    fn pump(&mut self, ctx: &egui::Context) {
        self.pump_platform(ctx);

        // 安全级别：服务端回显了就对回来；还没回显时先信本地（拖动要即时反馈）
        if let Some(p) = self.level_pending {
            if self.snap.security_level == p {
                self.level_pending = None;
                self.level_view = self.snap.security_level;
            }
        } else {
            self.level_view = self.snap.security_level;
        }
        self.sync_selection();
        if let Some(sel) = self.selected.clone() {
            if !self.snap.apps.iter().any(|a| a.key == sel) && !self.waves.contains_key(&sel) {
                self.selected = self.snap.apps.first().map(|a| a.key.clone());
            }
        }
    }

    /// 有新快照时点亮对应的灯。看的是 **terminal 窗体里那几条记录**：
    /// 选中应用、当前页签（tcp / udp）的连接。它们在动，灯才闪。
    fn update_blink(&mut self) {
        if !self.detail_open {
            return; // 没开终端窗体，就没有「记录更新」这回事
        }
        let Some(app) = self
            .selected
            .as_ref()
            .and_then(|k| self.snap.apps.iter().find(|a| &a.key == k))
        else {
            return;
        };
        let (mut up, mut down) = (0.0_f64, 0.0_f64);
        for c in &app.conn_list {
            let in_tab = match self.conn_tab {
                ConnTab::Tcp => c.proto == "tcp",
                ConnTab::Udp => c.proto != "tcp",
            };
            if !in_tab {
                continue;
            }
            up += c.up_bps;
            down += c.down_bps;
        }
        // 1 B/s 以下算「没动」：采样噪声不该让灯一直闪
        let now = std::time::Instant::now();
        if up >= 1.0 {
            self.up_blink = Some(now);
        }
        if down >= 1.0 {
            self.down_blink = Some(now);
        }
    }

    /// 脉冲过完就清掉状态，否则刷新率会一直挂在 60fps。
    fn expire_blink(&mut self) {
        let now = std::time::Instant::now();
        if blink_level(self.up_blink, now) <= 0.0 {
            self.up_blink = None;
        }
        if blink_level(self.down_blink, now) <= 0.0 {
            self.down_blink = None;
        }
    }

    /// 无装饰窗口的边角拖拽。
    ///
    /// 关掉系统装饰后，能不能拖边缘改大小就取决于合成器了（mutter 一般还行，
    /// 但不保证）。这里自己兜一层：只覆盖最外侧 5px，那圈本来就压不到任何控件。
    fn resize_edges(&mut self, ui: &mut Ui) {
        use egui::viewport::ResizeDirection as D;
        let ctx = ui.ctx().clone();
        let s = ui.max_rect();
        const W: f32 = 5.0;
        let spots = [
            (
                Rect::from_min_max(pos2(s.left(), s.top()), pos2(s.left() + W, s.bottom() - W)),
                D::West,
            ),
            (
                Rect::from_min_max(
                    pos2(s.right() - W, s.top()),
                    pos2(s.right(), s.bottom() - W),
                ),
                D::East,
            ),
            (
                Rect::from_min_max(
                    pos2(s.left() + W, s.bottom() - W),
                    pos2(s.right() - W, s.bottom()),
                ),
                D::South,
            ),
            (
                Rect::from_min_max(
                    pos2(s.left(), s.bottom() - W),
                    pos2(s.left() + W, s.bottom()),
                ),
                D::SouthWest,
            ),
            (
                Rect::from_min_max(
                    pos2(s.right() - W, s.bottom() - W),
                    pos2(s.right(), s.bottom()),
                ),
                D::SouthEast,
            ),
        ];
        for (i, (rect, dir)) in spots.into_iter().enumerate() {
            let resp = ui.interact(rect, ui.id().with(("rsz", i)), Sense::drag());
            if resp.hovered() {
                ui.ctx().set_cursor_icon(match dir {
                    D::West | D::East => egui::CursorIcon::ResizeHorizontal,
                    D::South => egui::CursorIcon::ResizeVertical,
                    _ => egui::CursorIcon::ResizeNwSe,
                });
            }
            if resp.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
            }
        }
    }

    /// 采集器断了就自己接回来。
    ///
    /// 以前只会把底栏改成「已退出」，数据停在最后一帧——看着像卡死，
    /// 而规则可能还在生效，用户完全不知道。现在按 1/2/4/8…30 秒退避重试。
    fn try_reconnect(&mut self) {
        self.try_reconnect_platform();
    }

    /// 决定当前选中哪一行。抽出来是为了能直接测——这里曾经有个 bug：
    /// pinned 旋钮每帧都把选中项按回去，用户点谁都会在下一帧跳回原值。
    fn sync_selection(&mut self) {
        // QA 旋钮只认一次：命中后立刻清空，之后选择权交回用户。
        if let Some(name) = self.pinned.clone() {
            if let Some(a) = self.snap.apps.iter().find(|a| a.name == name) {
                self.selected = Some(a.key.clone());
                self.user_picked = true;
                self.pinned = None;
            }
        }
        // 用户没自己选过时，跟着第一行（列表按累计流量排，第一行就是最活跃的）。
        if !self.user_picked {
            if let Some(first) = self.snap.apps.first() {
                self.selected = Some(first.key.clone());
            }
        }
        if self.selected.is_none() {
            self.selected = self.snap.apps.first().map(|a| a.key.clone());
        }
    }

    fn push_waves(&mut self, snap: &Snapshot) {
        let (mut sum_up, mut sum_down) = (0.0_f64, 0.0_f64);
        for app in &snap.apps {
            sum_up += app.up_bps;
            sum_down += app.down_bps;
            let w = self.waves.entry(app.key.clone()).or_default();
            w.up.push(app.up_bps);
            w.down.push(app.down_bps);
            if w.up.len() > WAVE_LEN {
                let cut = w.up.len() - WAVE_LEN;
                w.up.drain(..cut);
            }
            if w.down.len() > WAVE_LEN {
                let cut = w.down.len() - WAVE_LEN;
                w.down.drain(..cut);
            }
        }
        push_point(&mut self.total, sum_up, sum_down);
    }

    fn handle_keys(&mut self, ui: &mut Ui) {
        // 搜索框有焦点时一个快捷键都不接。
        // 否则在搜索框里按回车会直接拦掉当前选中的应用——用户只是想确认输入。
        if ui.ctx().egui_wants_keyboard_input() {
            return;
        }
        let (down, up, enter, jump) = ui.input(|i| {
            // jump: (方向, 步长) —— Home/End 一次到顶底，PageUp/PageDown 一屏十几行
            let jump = if i.key_pressed(egui::Key::Home) {
                Some((-1, 9999))
            } else if i.key_pressed(egui::Key::End) {
                Some((1, 9999))
            } else if i.key_pressed(egui::Key::PageUp) {
                Some((-1, 10))
            } else if i.key_pressed(egui::Key::PageDown) {
                Some((1, 10))
            } else {
                None
            };
            (
                i.key_pressed(egui::Key::ArrowDown),
                i.key_pressed(egui::Key::ArrowUp),
                i.key_pressed(egui::Key::Enter),
                jump,
            )
        });
        // 键盘只看「表格实际显示的那份顺序」：过了筛子的行 + 当前排序方式。
        // 以前走的是采集端的累计流量序，点了表头改名序之后 ↓ 会跳到视觉上不相邻的行。
        // 克隆一份是因为同一个函数后面要改 self（提示、选中），借用会打架；
        // 应用数是几十条，每秒一次不值一提。
        let q = self.query.trim().to_lowercase();
        let visible: Vec<AppNet> = visible_apps(
            &self.snap.apps,
            &q,
            self.only_active,
            self.only_others,
            self.sort_by,
            &self.rate_order,
        )
        .into_iter()
        .cloned()
        .collect();

        if enter {
            // 回车与点开关走同一段逻辑，两处行为不会走偏。
            if let Some(sel) = self.selected.clone() {
                match visible.iter().find(|a| a.key == sel) {
                    Some(app) => self.toggle_block(app),
                    // 选中的行被搜索筛掉了就别动手：眼睛看不见的东西不该被拦。
                    None => {
                        if self.snap.apps.iter().any(|a| a.key == sel) {
                            self.notice =
                                Some(("选中的行已被筛掉，先选中看得见的行".into(), theme::WARN));
                        }
                    }
                }
            }
            return;
        }
        if !down && !up && jump.is_none() {
            return;
        }
        let keys: Vec<String> = visible.iter().map(|a| a.key.clone()).collect();
        if keys.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|s| keys.iter().position(|k| k == s))
            .unwrap_or(0);
        let next = match jump {
            Some((dir, step)) => {
                let target = cur as i64 + dir as i64 * step as i64;
                target.clamp(0, keys.len() as i64 - 1) as usize
            }
            None if down => (cur + 1).min(keys.len() - 1),
            None => cur.saturating_sub(1),
        };
        self.selected = Some(keys[next].clone());
        self.user_picked = true;
        self.detail_open = true;
    }

    fn send(&mut self, cmd: Cmd) {
        let Some(h) = self.helper.as_mut() else {
            self.notice = Some(("采集器没在运行".into(), theme::DANGER));
            return;
        };
        match h.send(&cmd) {
            Ok(()) => {
                if let Cmd::Block { key } = &cmd {
                    self.notice = Some((format!("已下发阻断：{key}"), theme::WARN));
                }
            }
            Err(e) => self.notice = Some((e, theme::DANGER)),
        }
    }

    fn toggle_block(&mut self, app: &AppNet) {
        // 没有特权时改不了防火墙，直接说清楚，别让按钮点了像坏了一样。
        if !self.snap.privileged {
            self.notice = Some((
                "要改防火墙规则需要先授权（采集器以 root 运行）".into(),
                theme::WARN,
            ));
            return;
        }
        let blocked = app.blocked;
        let key = app.key.clone();
        if blocked {
            self.send(Cmd::Unblock { key });
        } else {
            self.send(Cmd::Block { key });
        }
    }

    /// 自绘标题栏：标题 + 官网外链 + 窗口按钮，整条空白处可拖动。
    ///
    /// 关掉了系统装饰才有这一条——只有自绘才能把外链图标放进标题行。
    fn title_bar(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("titlebar")
            .exact_size(34.0)
            .frame(
                Frame::NONE
                    .fill(theme::CHROME)
                    .inner_margin(Margin::symmetric(10, 4))
                    .stroke(Stroke::new(1.0, theme::SEP)),
            )
            .show(ui, |ui| {
                let full = ui.available_rect_before_wrap();
                // 先注册拖动区（底层），再放控件（上层）——反过来的话按钮点不动。
                let drag =
                    ui.interact(full, ui.id().with("titlebar_drag"), Sense::click_and_drag());
                if drag.drag_started() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                if drag.double_clicked() {
                    let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
                }

                ui.horizontal_centered(|ui| {
                    // 应用图标：跟 Dock/托盘同一个图，只是这里画在标题行里
                    let tex = self
                        .icon_tex
                        .get_or_insert_with(|| load_app_icon(ui.ctx()))
                        .clone();
                    ui.add(egui::Image::new((tex.id(), egui::vec2(17.0, 17.0))));
                    ui.add_space(6.0);
                    ui.label(RichText::new("天网哨兵").size(12.5).color(theme::TEXT));
                    // 域名本身就是入口：平时跟副标题同灰度，悬停提亮、光标变手型。
                    // 颜色必须在绘制前定，而悬停结果绘制后才有——所以用上一帧的
                    // 悬停状态决定这一帧的颜色，差一帧肉眼看不出来。
                    let hot = self.link_hot;
                    let text = RichText::new("· Skynet.Club").size(10.5).color(if hot {
                        theme::TEXT
                    } else {
                        theme::FAINT
                    });
                    let resp = ui
                        .add(egui::Label::new(text).sense(Sense::click()))
                        .on_hover_text("打开 skynet.club");
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.hovered() != self.link_hot {
                        self.link_hot = resp.hovered();
                        ui.ctx().request_repaint();
                    }
                    if resp.clicked() {
                        crate::platform::open_url("https://skynet.club");
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if win_button(ui, WinBtn::Close) {
                            // 关窗口前先把规则摘掉，绝不给系统留一张拦人的表
                            if let Some(h) = self.helper.as_mut() {
                                let _ = h.send(&Cmd::Release);
                                let _ = h.send(&Cmd::Quit);
                            }
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if win_button(ui, WinBtn::Max) {
                            let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
                        }
                        if win_button(ui, WinBtn::Min) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        // 最小化的左边：切到火柴盒模式（两种显示互斥）
                        if win_button(ui, WinBtn::Mini) {
                            self.enter_mini(&ctx);
                        }
                    });
                });
            });
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        egui::Panel::top("bar")
            .exact_size(46.0)
            .frame(
                Frame::NONE
                    .fill(theme::DOCK)
                    .inner_margin(Margin::symmetric(14, 8))
                    .stroke(Stroke::new(1.0, theme::SEP)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} 个应用联网", self.snap.apps.len()))
                            .size(11.0)
                            .color(theme::FAINT),
                    );

                    ui.add_space(14.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.query)
                            .hint_text("搜应用 / 厂商 / 用户")
                            .desired_width(170.0)
                            .font(egui::TextStyle::Body),
                    );
                    // 两个筛子：有流量、只看别人用户的
                    filter_chip(ui, "有流量", &mut self.only_active);
                    filter_chip(ui, "他人", &mut self.only_others);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // 高危端口：谁在监听、防护开没开
                        let risky: Vec<(u16, &'static str)> = self
                            .snap
                            .apps
                            .iter()
                            .flat_map(|a| {
                                a.listen_ports.iter().filter_map(|p| {
                                    crate::guard::high_risk_label(*p).map(|l| (*p, l))
                                })
                            })
                            .collect();
                        if !risky.is_empty() {
                            let detail: String = risky
                                .iter()
                                .map(|(p, l)| format!("{p} · {l}"))
                                .collect::<Vec<_>>()
                                .join("\n");
                            ui.label(
                                RichText::new(format!("高危端口 {}", risky.len()))
                                    .size(11.0)
                                    .color(theme::DANGER),
                            )
                            .on_hover_text(format!("本机正在监听：\n{detail}"));
                            ui.add_space(8.0);
                        }
                        // 统计用「规则数」而不是「当前生效数」：
                        // 应用没开着时规则还在，数字不该跟着跳。
                        if self.snap.rule_count > 0 {
                            // 带上内核计数：拦住了没有、拦了多少，nft 自己记得比我们清楚
                            let hit = if self.snap.blocked_pkts > 0 {
                                format!(
                                    " · 拦 {} 包 / {}",
                                    compact_num(self.snap.blocked_pkts),
                                    crate::model::human_bytes(self.snap.blocked_bytes)
                                )
                            } else {
                                String::new()
                            };
                            ui.label(
                                RichText::new(format!("已拦截 {}{hit} ", self.snap.rule_count))
                                    .size(11.0)
                                    .color(theme::WARN),
                            )
                            .on_hover_text(format!(
                                "规则存在磁盘上，关掉界面或重启后仍然生效。\n\
                                 内核计数器：{} 个包 / {} 字节（nft 记的，不是本程序数的）",
                                compact_num(self.snap.blocked_pkts),
                                crate::model::human_bytes(self.snap.blocked_bytes)
                            ));
                        }

                        if !self.snap.privileged
                            && self.snap.error.is_none()
                            && ui
                                .add(
                                    Button::new(RichText::new("授权查看全部").size(11.5))
                                        .min_size(vec2(110.0, 24.0)),
                                )
                                .clicked()
                        {
                            self.elevate();
                        }
                    });
                });
            });
    }

    fn elevate(&mut self) {
        self.elevate_platform();
    }

    fn bottom_bar(&mut self, ui: &mut Ui) {
        egui::Panel::bottom("status")
            .exact_size(28.0)
            // 右边距取 12：和右侧详情卡的 inner_margin(12) 一致，
            // 底栏最右边的方向控件才会和上面 terminal 窗体的右边框落在同一条竖线上。
            .frame(Frame::NONE.fill(theme::BG).inner_margin(Margin {
                left: 14,
                right: 12,
                top: 4,
                bottom: 4,
            }))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // 刚动过安全级别：先把这一档是什么意思说一句（3 秒）。
                    // 三档各挡什么，用户记不住；把它写在滑块旁边又放不下。
                    let hint = self
                        .level_hint_at
                        .filter(|t| self.qa_hold_hint || t.elapsed() < Duration::from_secs(3))
                        .map(|_| self.level_view.desc());
                    // 一律截断：长错误消息曾经把底栏右边那组控件挤掉过
                    if let Some(msg) = hint {
                        ui.add(
                            egui::Label::new(RichText::new(msg).size(11.0).color(theme::DIM))
                                .truncate(),
                        );
                    } else if let Some((msg, color)) = &self.notice {
                        ui.add(
                            egui::Label::new(RichText::new(msg).size(11.0).color(*color))
                                .truncate(),
                        );
                    } else if let Some(err) = &self.snap.error {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("采集异常：{err}"))
                                    .size(11.0)
                                    .color(theme::DANGER),
                            )
                            .truncate(),
                        );
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.status).size(11.0).color(theme::FAINT),
                            )
                            .truncate(),
                        );
                    }

                    // 右侧：安全级别。用局部变量收结果，避免在闭包里和 self 抢借用。
                    let cur = self.level_view;
                    let mut picked: Option<SecurityLevel> = None;
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // item_spacing 会在右缘留出同样宽的空隙（踩过），清零后手动加间距
                        ui.spacing_mut().item_spacing.x = 0.0;
                        if let Some(lv) = level_switch(ui, cur) {
                            picked = Some(lv);
                        }
                        ui.add_space(10.0);
                        ui.label(RichText::new("安全级别").size(10.5).color(theme::FAINT));
                    });
                    if let Some(lv) = picked {
                        if lv != cur {
                            self.level_view = lv;
                            self.level_pending = Some(lv);
                            self.level_hint_at = Some(std::time::Instant::now());
                            self.send(Cmd::SetLevel { level: lv });
                        }
                    }
                });
            });
    }

    /// 表头上方的全机流量总览。高度正好三行列表，宽度与列表同宽——
    /// 一眼看到「整机现在多忙、什么时候起过峰」，再往下看是哪个应用干的。
    fn traffic_panel(&mut self, ui: &mut Ui) {
        let width = ui.available_width();
        let height = ROW_H * 3.0;
        let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
        let p = ui.painter().clone();

        p.rect_filled(rect, 0.0, Color32::from_rgb(0x1b, 0x1b, 0x1b));
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, theme::SEP), StrokeKind::Inside);

        let cur_up = self.total.up.last().copied().unwrap_or(0.0);
        let cur_down = self.total.down.last().copied().unwrap_or(0.0);
        let peak_down = self.total.down.iter().copied().fold(0.0_f64, f64::max);
        let peak_up = self.total.up.iter().copied().fold(0.0_f64, f64::max);

        p.text(
            pos2(rect.left() + 10.0, rect.top() + 12.0),
            Align2::LEFT_CENTER,
            "全机流量 · 近 1 分钟",
            FontId::proportional(10.5),
            theme::FAINT,
        );

        // 速率读数竖排三行，贴在波形右端：横排三列太占宽度，还得靠大间距分隔。
        // 竖排后图标左对齐成一竖列，数值右对齐成一竖列，两列都稳。
        let block = Rect::from_min_max(
            pos2(rect.right() - 10.0 - RATE_BLOCK_W, rect.top() + 6.0),
            pos2(rect.right() - 10.0, rect.top() + 6.0 + RATE_LINE_H * 3.0),
        );
        // 颜色跟着曲线走：上行蓝、下行绿，图标、数字、单位同一色，一眼对得上图。
        rate_line(&p, block, 0, "↑", cur_up, theme::ACCENT);
        rate_line(&p, block, 1, "↓", cur_down, theme::OK);
        // 峰值没有方向，保持中性灰。标签用「↑ ₚ」（向下标 peak），比两个汉字省宽度。
        rate_line(&p, block, 2, "↑ ₚ", peak_down.max(peak_up), theme::FAINT);

        // 波形右边给读数块让位，两者水平不重叠，纵向可以共用高度。
        let chart = Rect::from_min_max(
            pos2(rect.left() + 10.0, rect.top() + 22.0),
            pos2(block.left() - 10.0, rect.bottom() - 8.0),
        );
        if self.total.up.len() < 10 {
            p.text(
                pos2(chart.left(), chart.center().y),
                Align2::LEFT_CENTER,
                "采集中…",
                FontId::proportional(10.0),
                theme::SEP,
            );
        }
        traffic_chart(&p, chart, &self.total.up, &self.total.down);
    }

    fn table(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
        let wave_w = wave_width(ui.available_width());
        self.traffic_panel(ui);
        ui.add_space(6.0);
        if let Some(next) = header_row(ui, wave_w, self.sort_by) {
            self.sort_by = next;
            // 点「带宽」时把这一刻的数值冻下来：数字仍每秒刷新，行序不再跟着变。
            // 否则排序键是瞬时的，每秒重排一次，用户点按钮那一行已经移位了。
            self.rate_order = if next == SortBy::Rate {
                self.snap
                    .apps
                    .iter()
                    .map(|a| (a.key.clone(), a.bps()))
                    .collect()
            } else {
                HashMap::new()
            };
        }

        let mut clicked_row: Option<String> = None;

        // 三个筛子：搜索词（名字/厂商/用户）、有流量、只看他人。
        // 过滤只影响显示，不影响采集与拦截状态。
        let q = self.query.trim().to_lowercase();
        let visible = visible_apps(
            &self.snap.apps,
            &q,
            self.only_active,
            self.only_others,
            self.sort_by,
            &self.rate_order,
        );

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if visible.is_empty() {
                    ui.add_space(28.0);
                    ui.vertical_centered(|ui| {
                        let msg = if !self.snap.apps.is_empty() {
                            "没有匹配的应用（清掉筛选试试）"
                        } else if self.snap.privileged {
                            "当前没有联网进程"
                        } else {
                            "未授权：只能看到自己用户下的联网进程"
                        };
                        ui.label(RichText::new(msg).size(12.0).color(theme::FAINT));
                    });
                    return;
                }

                for (idx, app) in visible.iter().enumerate() {
                    let sel = self.selected.as_deref() == Some(app.key.as_str());
                    let (rect, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), Sense::hover());

                    let bg = if sel {
                        theme::ROW_SEL
                    } else if app.blocked {
                        // 列表不再有开关，阻断状态只能靠底色说：极淡的红，不刺眼但看得出
                        Color32::from_rgb(0x3f, 0x31, 0x31)
                    } else if idx % 2 == 0 {
                        theme::ROW
                    } else {
                        theme::ROW_ALT
                    };
                    ui.painter().rect_filled(rect, 0.0, bg);

                    // 整行可点：列表只负责选，操控在右侧详情卡里
                    let row_resp = ui.interact(rect, ui.id().with(("row", idx)), Sense::click());
                    if row_resp.hovered() && !sel {
                        ui.painter().rect_filled(rect, 0.0, theme::ROW_HOVER);
                    }
                    let was_clicked = row_resp.clicked();
                    // 列宽必然截断（长应用名、长厂商、路径），悬停给出完整信息，
                    // 不然那些省略号后面是什么就永远看不到
                    let extra = format!(
                        "{}{}",
                        if app.session.is_empty() {
                            String::new()
                        } else {
                            format!("\n会话：{}", app.session)
                        },
                        if app.domains.is_empty() {
                            String::new()
                        } else {
                            format!("\n域名：{}", app.domains.join("、"))
                        }
                    );
                    row_resp.on_hover_text(format!(
                        "{}\n{}\n{}\n{} 个进程 · {} 条连接{}",
                        app.name,
                        app.vendor,
                        short_exe(&app.exe),
                        app.pids.len(),
                        app.conns,
                        extra
                    ));
                    if was_clicked {
                        clicked_row = Some(app.key.clone());
                    }

                    let mut x = rect.left() + 10.0;
                    let y = rect.center().y;

                    // 应用名 · 他人进程前面一个小圆点
                    if !app.mine {
                        ui.painter()
                            .circle_filled(pos2(x + 2.0, y), 2.6, theme::WARN);
                    }
                    let name_x = if app.mine { x } else { x + 10.0 };
                    // 监听高危端口的应用名字用警示色，扫一眼就能挑出来
                    let has_risk = app
                        .listen_ports
                        .iter()
                        .any(|p| crate::guard::high_risk_label(*p).is_some());
                    let name_color = if app.blocked {
                        theme::FAINT
                    } else if has_risk {
                        theme::DANGER
                    } else {
                        theme::TEXT
                    };
                    cell_text(
                        ui,
                        name_x,
                        y,
                        C_NAME - 14.0,
                        &app.name,
                        name_color,
                        false,
                        12.0,
                    );
                    x += C_NAME;

                    cell_text(
                        ui,
                        x,
                        y,
                        C_VENDOR - 8.0,
                        &app.vendor,
                        theme::DIM,
                        false,
                        11.5,
                    );
                    x += C_VENDOR;

                    cell_text(
                        ui,
                        x,
                        y,
                        C_USER - 8.0,
                        &app.user,
                        if app.mine { theme::DIM } else { theme::WARN },
                        false,
                        11.5,
                    );
                    x += C_USER;

                    let ports = ports_text(app);
                    cell_text(ui, x, y, C_PORT - 8.0, &ports, theme::DIM, false, 11.5);
                    x += C_PORT;

                    let (up_v, up_u) = human_rate(app.up_bps);
                    let (dn_v, dn_u) = human_rate(app.down_bps);
                    let (bw_v, bw_u) = human_rate(app.bps());
                    cell_num(ui, x, y, C_UP - 6.0, &format!("{up_v} {up_u}"), theme::DIM);
                    x += C_UP;
                    cell_num(
                        ui,
                        x,
                        y,
                        C_DOWN - 6.0,
                        &format!("{dn_v} {dn_u}"),
                        theme::DIM,
                    );
                    x += C_DOWN;
                    cell_num(ui, x, y, C_BW - 6.0, &format!("{bw_v} {bw_u}"), theme::TEXT);
                    x += C_BW;

                    let wave_rect = Rect::from_min_size(
                        pos2(x + 2.0, rect.top() + 5.0),
                        vec2(wave_w - 8.0, ROW_H - 10.0),
                    );
                    match self.waves.get(&app.key) {
                        Some(w) if w.up.len() > 2 => sparkline(ui, wave_rect, &w.up, &w.down),
                        _ => {
                            ui.painter().text(
                                pos2(wave_rect.left(), wave_rect.center().y),
                                Align2::LEFT_CENTER,
                                "采样中…",
                                FontId::proportional(10.0),
                                theme::SEP,
                            );
                        }
                    }
                    x += wave_w;
                    let _ = x;

                    // 被阻断的行在波形右侧给一个极小的红点，滚动时也能扫到
                    if app.blocked {
                        ui.painter().circle_filled(
                            pos2(rect.right() - 12.0, rect.center().y),
                            3.0,
                            theme::DANGER,
                        );
                    }
                }
            });

        if let Some(key) = clicked_row {
            self.selected = Some(key);
            self.user_picked = true;
            self.detail_open = true;
        }
    }

    fn detail(&mut self, ui: &mut Ui) {
        if !self.detail_open {
            return;
        }
        let Some(sel) = self.selected.clone() else {
            return;
        };
        let Some(app) = self.snap.apps.iter().find(|a| a.key == sel).cloned() else {
            return;
        };
        let mut close_req = false;
        let mut block_req = false;
        let mut kill_req = false;
        egui::Panel::right("detail")
            .exact_size(300.0)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(theme::DOCK)
                    .inner_margin(Margin::symmetric(DETAIL_MARGIN, DETAIL_MARGIN))
                    .stroke(Stroke::new(1.0, theme::SEP)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&app.name).size(14.0).color(theme::TEXT))
                            .truncate(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // 手绘的关闭叉：不依赖任何字形，跨平台一致
                        let (rect, resp) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::click());
                        let c = if resp.hovered() {
                            theme::TEXT
                        } else {
                            theme::FAINT
                        };
                        let r = rect.shrink(4.5);
                        let stroke = Stroke::new(1.4, c);
                        ui.painter()
                            .line_segment([r.left_top(), r.right_bottom()], stroke);
                        ui.painter()
                            .line_segment([r.right_top(), r.left_bottom()], stroke);
                        if resp.clicked() {
                            close_req = true;
                        }
                    });
                });
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!("{} · {}", app.vendor, app.user))
                        .size(11.0)
                        .color(theme::FAINT),
                );
                ui.add_space(10.0);

                kv(ui, "可执行文件", &short_exe(&app.exe));
                if !app.session.is_empty() {
                    kv(ui, "会话", &app.session);
                }
                kv(ui, "用户", &format!("{}（uid {}）", app.user, app.uid));
                kv(
                    ui,
                    "进程",
                    &format!("{} 个 · PID {}", app.pids.len(), pid_list(&app.pids)),
                );
                kv(ui, "连接", &format!("{} 条", app.conns));
                // 只有事件源真的在跑才显示；没有就别摆一个恒为 0 的噪音行
                let conns_per_min = self.conn_rings.get(&app.key).map(|r| r.sum()).unwrap_or(0);
                if conns_per_min > 0 {
                    kv(ui, "新建连接", &format!("{conns_per_min} / 分钟"));
                }
                kv(ui, "监听端口", &ports_detail(&app.listen_ports));
                if !app.domains.is_empty() {
                    // 跟端口一个口径：前三个列出，多了给计数，别撑爆一行
                    let head = app
                        .domains
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("、");
                    let shown = if app.domains.len() > 3 {
                        format!("{head} 等 {} 个", app.domains.len())
                    } else {
                        head
                    };
                    kv(ui, "域名", &shown);
                }
                let risky: Vec<String> = app
                    .listen_ports
                    .iter()
                    .filter_map(|p| crate::guard::high_risk_label(*p).map(|l| format!("{p} · {l}")))
                    .collect();
                if !risky.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("高危端口").size(11.0).color(theme::DANGER));
                        ui.label(
                            RichText::new(risky.join("、"))
                                .size(11.0)
                                .color(theme::DANGER),
                        );
                    });
                }
                kv(ui, "累计上行", &human_bytes(app.total_up));
                kv(ui, "累计下行", &human_bytes(app.total_down));

                ui.add_space(10.0);
                // 两个动作并排：拦截（可逆）/ 解除，关闭进程（不可逆，要点两次）。
                // 图标手画，不引 SVG 管线：只有三个形状，为它加 resvg 会把二进制抬大一截。
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (label, icon, fg, fill, hint) = if app.blocked {
                        (
                            "解除拦截",
                            ActionIcon::Check,
                            theme::DIM,
                            theme::FIELD,
                            "解除拦截，恢复这个应用的网络",
                        )
                    } else {
                        (
                            "拦截",
                            ActionIcon::Ban,
                            theme::DANGER,
                            theme::DANGER.gamma_multiply(0.16),
                            "断掉这个应用的全部出站流量（可解除）",
                        )
                    };
                    if action_button(ui, icon, label, fg, fill, hint) {
                        block_req = true;
                    }

                    // 关闭进程：第一次点变成「确认关闭」，3 秒内再点才真发信号。
                    // 杀进程不可逆，值一步误触的代价比多点一次大得多。
                    let confirming = self
                        .kill_confirm
                        .as_ref()
                        .map(|(k, t)| k == &app.key && *t > std::time::Instant::now())
                        .unwrap_or(false);
                    let (ktext, kfg, kfill) = if confirming {
                        ("确认关闭", theme::TEXT, theme::DANGER.gamma_multiply(0.55))
                    } else {
                        ("关闭进程", theme::WARN, theme::WARN.gamma_multiply(0.14))
                    };
                    if action_button(
                        ui,
                        ActionIcon::Power,
                        ktext,
                        kfg,
                        kfill,
                        "向该应用的进程发送 SIGTERM，不可撤销",
                    ) {
                        kill_req = true;
                    }
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(6.0);

                // tcp / udp 各占一个页签，一次只看一组。组内活跃的排前面——
                // 否则一屏全是闲着的 LISTEN/UNCONN，在传数据的那几条被挤到看不见。
                let mut tcp: Vec<&Conn> =
                    app.conn_list.iter().filter(|c| c.proto == "tcp").collect();
                let mut udp: Vec<&Conn> =
                    app.conn_list.iter().filter(|c| c.proto != "tcp").collect();
                // 排序方向由底栏那对箭头决定：点 ↑ 谁在上传最多排最前，点 ↓ 按下行
                let busy = |a: &&Conn, b: &&Conn| match self.conn_sort {
                    ConnSort::Up => b.up_bps.total_cmp(&a.up_bps),
                    ConnSort::Down => b.down_bps.total_cmp(&a.down_bps),
                };
                tcp.sort_by(busy);
                udp.sort_by(busy);

                // 一行装三样：连接标签、tcp/udp 切换按钮（点一下换一边）、右端的方向控件。
                // 方向控件用 right_to_left 贴右缘——详情卡的内容宽度就等于 terminal 窗体的宽度，
                // 所以它的右端和窗体的右边框是同一条竖线。
                let mut flip_tab = false;
                let mut set_sort: Option<ConnSort> = None;
                ui.horizontal(|ui| {
                    ui.label(RichText::new("连接").size(11.5).color(theme::DIM));
                    ui.add_space(4.0);
                    ui.spacing_mut().item_spacing.x = 6.0;
                    // 按钮保留原来单个页签的宽度：合并省下的那一格正好给方向控件
                    let half = (ui.available_width() - 6.0) / 2.0;
                    let (name, n) = match self.conn_tab {
                        ConnTab::Tcp => ("tcp", tcp.len()),
                        ConnTab::Udp => ("udp", udp.len()),
                    };
                    if tab_button(ui, name, n, true, half) {
                        flip_tab = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // 右端必须贴住边界：item_spacing 会在布局右缘留出同样的空隙，
                        // 那会让方向控件比 terminal 窗体的右边框短一截（实测差 12.8px）。
                        // 所以这里清零，间距用手动 add_space 给。
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let now = std::time::Instant::now();
                        let fixed = self.blink_fixed;
                        let down = if fixed > 0.0 {
                            fixed
                        } else {
                            blink_level(self.down_blink, now)
                        };
                        let up = if fixed > 0.0 {
                            fixed
                        } else {
                            blink_level(self.up_blink, now)
                        };
                        if dir_chip(
                            ui,
                            "下行",
                            self.conn_sort == ConnSort::Down,
                            theme::OK,
                            down,
                        ) {
                            set_sort = Some(ConnSort::Down);
                        }
                        ui.add_space(8.0 * 1.6); // 原 item_spacing 的 1.6 倍
                        if dir_chip(
                            ui,
                            "上行",
                            self.conn_sort == ConnSort::Up,
                            theme::ACCENT,
                            up,
                        ) {
                            set_sort = Some(ConnSort::Up);
                        }
                    });
                });
                if flip_tab {
                    self.conn_tab = next_tab(self.conn_tab);
                }
                if let Some(s) = set_sort {
                    self.conn_sort = s;
                }
                ui.add_space(4.0);

                let shown: &[&Conn] = if self.conn_tab == ConnTab::Tcp {
                    &tcp
                } else {
                    &udp
                };
                let empty_hint = match self.conn_tab {
                    ConnTab::Tcp => "  没有 tcp 连接",
                    ConnTab::Udp => "  没有 udp 连接",
                };

                // 「另有 N 条超出上限」这句说明要放在 terminal 上面：
                // terminal 是详情卡的底部面板，得贴住详情卡的下缘，下面不再挂东西。
                if app.conn_list.len() < app.conns {
                    ui.label(
                        RichText::new(format!(
                            "另有 {} 条超出上限未采集",
                            app.conns - app.conn_list.len()
                        ))
                        .monospace()
                        .size(10.0)
                        .color(MATRIX_DIM),
                    );
                    ui.add_space(4.0);
                }

                // 高度写死：空列表也要占同样一块地方。
                // 原来「没连接」走的是另一条分支、只画一行提示，窗体当场塌成一行高；
                // 于是在应用之间切来切去时这块忽高忽低，整张详情卡跟着上下跳。
                // 把 terminal 推到剩余空间的底部：上面这段 spacer 吃掉「内容到详情卡下缘」
                // 之间的空档，让 terminal 底边与左右一样只留 DETAIL_MARGIN，不再悬空。
                ui.add_space((ui.available_height() - TERM_FRAME_H).max(0.0));
                terminal_frame().show(ui, |ui| {
                    ui.set_min_height(TERM_BODY_H);
                    ui.set_max_height(TERM_BODY_H);
                    if shown.is_empty() {
                        ui.label(
                            RichText::new(empty_hint)
                                .monospace()
                                .size(10.5)
                                .color(MATRIX_DIM),
                        );
                    } else {
                        // show_rows 只渲染可见范围：浏览器这种几百条连接的应用，
                        // 全量绘制的开销是每帧几千次文字绘制，虚拟化后只剩几十次。
                        egui::ScrollArea::vertical()
                            .id_salt("connterm")
                            .auto_shrink([false, false])
                            .show_rows(ui, CONN_ROW_H, shown.len(), |ui, range| {
                                for i in range {
                                    if let Some(c) = shown.get(i) {
                                        conn_row(ui, c, self.conn_sort);
                                    }
                                }
                            });
                    }
                });
            });

        // 闭包内只置标志，动作在这里做：避免在 UI 闭包里反复借 self。
        if close_req {
            self.detail_open = false;
            self.kill_confirm = None;
        }
        if block_req {
            self.toggle_block(&app);
        }
        if kill_req {
            match kill_step(
                self.kill_confirm.as_ref(),
                &app.key,
                std::time::Instant::now(),
            ) {
                KillStep::Fire => {
                    self.send(Cmd::Kill {
                        key: app.key.clone(),
                        exe: app.exe.clone(),
                    });
                    self.kill_confirm = None;
                }
                KillStep::Arm(until) => {
                    self.kill_confirm = Some((app.key.clone(), until));
                    self.notice = Some(("再点一次确认关闭进程".into(), theme::WARN));
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Sentinel {
    /// 平台启动：拉取 helper，返回（helper, backend, 状态文案, 是否提权, 初始快照）。
    fn platform_launch() -> (
        Option<Helper>,
        Option<Box<dyn crate::platform::Backend>>,
        String,
        bool,
        Snapshot,
    ) {
        let uid = crate::platform::current_uid();
        // 默认就走提权：装了 polkit 规则时是静默的，没装才会弹一次密码框。
        // FWMON_NO_ELEVATE=1 可以关掉（开发时省一次授权）。
        // 只有 polkit 规则装好了才默认提权：没装就提权等于每次启动弹一次密码框，
        // 比「安静地只看自己」更烦。装了规则就是静默的，用户不必知道这层。
        let policy_ready =
            std::path::Path::new("/usr/share/polkit-1/actions/club.skynet.fwmon.helper.policy")
                .exists();
        let want_elevate =
            policy_ready && std::env::var("FWMON_NO_ELEVATE").ok().as_deref() != Some("1");
        let (h, status) = match Helper::spawn(want_elevate, uid) {
            Ok(h) => (
                Some(h),
                if want_elevate {
                    "采集器以 root 运行，可见全部用户".to_string()
                } else {
                    "未授权，只能看到自己的进程".to_string()
                },
            ),
            // 提权被拒（用户点了取消、或没装 polkit 规则）：退回只看自己，
            // 不能因为这个让整个界面起不来。
            Err(_) if want_elevate => match Helper::spawn(false, uid) {
                Ok(h) => (
                    Some(h),
                    "未授权，只能看到自己的进程（可点右上角「授权查看全部」重试）".to_string(),
                ),
                Err(e2) => (None, e2),
            },
            Err(e) => (None, e),
        };
        (h, None, status, want_elevate, Snapshot::default())
    }

    fn pump_platform(&mut self, ctx: &egui::Context) {
        let mut got = false;
        let mut lines: Vec<String> = Vec::new();
        let mut gone = false;
        if let Some(h) = self.helper.as_mut() {
            loop {
                match h.rx.try_recv() {
                    Ok(line) => lines.push(line),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        gone = true;
                        break;
                    }
                }
            }
        }
        for line in lines {
            if let Ok(snap) = serde_json::from_str::<Snapshot>(&line) {
                if snap.ts != self.last_snap_ts {
                    self.last_snap_ts = snap.ts;
                    self.push_waves(&snap);
                    // 每秒推进一格「新建连接」窗口；消失的应用顺手清掉，不攒垃圾
                    for a in &snap.apps {
                        self.conn_rings
                            .entry(a.key.clone())
                            .or_default()
                            .push(a.connects_per_sec);
                    }
                    let live: Vec<String> = snap.apps.iter().map(|a| a.key.clone()).collect();
                    self.conn_rings.retain(|k, _| live.contains(k));
                    got = true;
                }
                // helper 是 root，它的成功/失败界面看不到，只能靠这条通道回传。
                if let Some(n) = &snap.notice {
                    let color = if n.contains("失败") {
                        theme::DANGER
                    } else {
                        theme::OK
                    };
                    self.notice = Some((n.clone(), color));
                }
                self.snap = snap;
            }
        }
        if gone {
            // 必须收割一次，否则子进程会变成僵尸挂在进程表里。
            // 先 kill 再 wait：管道关了但进程还活着时，直接 wait 会卡住 UI 线程。
            if let Some(mut dead) = self.helper.take() {
                let _ = dead.child.kill();
                let _ = dead.child.wait();
            }
            if self.reconnect_at.is_none() {
                self.reconnect_at = Some(std::time::Instant::now() + Duration::from_secs(1));
                self.reconnect_tries = 0;
            }
            self.status = "采集器断开，正在重连…".into();
        }
        if got {
            ctx.request_repaint();
            self.update_blink();
        }
    }

    fn try_reconnect_platform(&mut self) {
        let Some(at) = self.reconnect_at else { return };
        if std::time::Instant::now() < at {
            return;
        }
        let uid = crate::platform::current_uid();
        match Helper::spawn(self.last_elevate, uid) {
            Ok(h) => {
                self.helper = Some(h);
                self.reconnect_at = None;
                self.reconnect_tries = 0;
                self.notice = Some(("采集器已重新连上".into(), theme::OK));
                self.status = if self.last_elevate {
                    "采集器以 root 运行，可见全部用户".into()
                } else {
                    "采集器已启动".into()
                };
            }
            Err(e) => {
                self.reconnect_tries = self.reconnect_tries.saturating_add(1);
                let secs = (1u64 << self.reconnect_tries.min(4)).min(30);
                self.reconnect_at = Some(std::time::Instant::now() + Duration::from_secs(secs));
                self.status = format!("采集器断开，{secs} 秒后重试（{e}）");
            }
        }
    }

    fn elevate_platform(&mut self) {
        if let Some(old) = self.helper.as_mut() {
            let _ = old.send(&Cmd::Release);
            let _ = old.send(&Cmd::Quit);
            let _ = old.child.kill();
        }
        self.helper = None;
        let uid = crate::platform::current_uid();
        match Helper::spawn(true, uid) {
            Ok(h) => {
                self.status = "采集器以 root 运行，可见全部用户".into();
                self.helper = Some(h);
                self.last_elevate = true;
                self.reconnect_at = None;
            }
            Err(e) => self.notice = Some((format!("授权失败：{e}"), theme::DANGER)),
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Sentinel {
    /// 平台启动：直接拉 M1 观测后端，返回（helper, backend, 状态文案, 是否提权, 初始快照）。
    fn platform_launch() -> (
        Option<Helper>,
        Option<Box<dyn crate::platform::Backend>>,
        String,
        bool,
        Snapshot,
    ) {
        let mut be = crate::platform::backend();
        let mut snap = be.snapshot(0);
        snap.ts = crate::model::now_unix();
        (
            None,
            Some(Box::new(be)),
            "Windows 观测后端已连接".to_string(),
            false,
            snap,
        )
    }

    fn pump_platform(&mut self, ctx: &egui::Context) {
        if let Some(be) = self.backend.as_mut() {
            let ts = crate::model::now_unix();
            if ts != self.last_snap_ts {
                let mut snap = be.snapshot(0);
                snap.ts = ts;
                self.last_snap_ts = ts;
                self.push_waves(&snap);
                self.snap = snap;
                ctx.request_repaint();
                self.update_blink();
            }
        }
    }

    fn try_reconnect_platform(&mut self) {}

    fn elevate_platform(&mut self) {}
}

/// 把窗口「收进托盘」——Wayland 上其实是最小化。
///
/// winit 0.30 的 wayland 后端：
///   set_visible(false)  → 空实现（源码注释：Not possible on Wayland）
///   set_minimized(false) / focus_window() → 同样被忽略
/// 所以以前发 Visible(false) 在 GNOME/Wayland 上什么都不会发生 ——「点 × 没反应」就是这个。
/// X11 上 Visible(false) 仍然有效，两条都发。
fn hide_to_tray(ctx: &egui::Context) {
    // 只最小化、不 Visible(false)：
    // 真的 unmapped 之后 egui 就不再驱动这一帧的渲染，挂在它下面的浮窗会冻在最后一帧
    // （数字停住比不显示更误导——用户会以为真的没流量）。
    // 最小化时窗口系统会把它收起来，但主 viewport 仍算「存在」，浮窗能继续刷新。
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
}

impl eframe::App for Sentinel {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        // 回收已退出的采集器。被 SIGTERM 杀掉的 helper 只是「死了」，还得父进程 wait
        // 一次才会消失；不然每次重启都在进程表里留一个 defunct，`pgrep` 也会数错。
        if let Some(h) = self.helper.as_mut() {
            let _ = h.child.try_wait();
        }
        if let Some(at) = self.qa_box_at {
            if std::time::Instant::now() >= at {
                self.qa_box_at = None;
                eprintln!("QA：到点收成火柴盒形态");
                self.enter_mini(ui.ctx());
                // FWMON_QA_KEEP=1 时停在火柴盒不自动返回，方便验证图标与置顶
                if std::env::var("FWMON_QA_KEEP").is_err() {
                    self.qa_back_at =
                        Some(std::time::Instant::now() + std::time::Duration::from_secs(4));
                }
            }
        }
        self.handle_tray(ui.ctx());

        // 关窗口分两种：
        //   托盘菜单「退出」→ 摘规则、退 helper、真退出
        //   点标题栏的 X    → 收到托盘，采集和拦截继续跑（防火墙本该常驻）
        if ui.ctx().input(|i| i.viewport().close_requested()) {
            match self.close_action() {
                CloseAction::Exit => self.shutdown(),
                CloseAction::Hide => {
                    // 吃掉这次关闭请求，改成隐藏
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    if self.mini_mode {
                        // 火柴盒形态下收到关窗：回大窗。
                        // 去"最小化"会把 208×88 的小窗也收起来，用户就没有任何入口了。
                        self.leave_mini(ui.ctx());
                    } else {
                        hide_to_tray(ui.ctx());
                    }
                }
            }
        }

        // 键盘兜底：Ctrl+Q 真退出（摘规则、退 helper）。
        // 鼠标/托盘都有可能失灵，至少留一条一定能走的路。
        if ui
            .ctx()
            .input(|i| i.modifiers.command && i.key_pressed(egui::Key::Q))
        {
            self.shutdown();
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // QA：等几秒自动走一次「隐藏」，好让脚本验证收进托盘后还能叫回来。
        // 跟点 X 走的是同一条分支。
        if let Some(at) = self.qa_hide_at {
            if std::time::Instant::now() >= at {
                self.qa_hide_at = None;
                hide_to_tray(ui.ctx());
                eprintln!("QA: 已收窗口（Wayland 下是最小化）");
            }
        }
        self.draw(ui);
    }
}

/// 解码内置的应用图标，做成纹理。
///
/// 用 64×64 的 PNG 而不是 16×16：这块屏幕是 2 倍缩放，17px 的点位实际要 34 像素。
/// 图标本身是矢量，重新导出只要 `rsvg-convert -w 64 -h 64` 一条命令。
fn load_app_icon(ctx: &egui::Context) -> egui::TextureHandle {
    const PNG: &[u8] = include_bytes!("../assets/icon-64.png");

    // 解码失败不能让整个界面起不来：画个空占位就行。
    let img = decode_icon(PNG)
        .unwrap_or_else(|| egui::ColorImage::filled([64, 64], egui::Color32::TRANSPARENT));
    ctx.load_texture("app-icon", img, egui::TextureOptions::LINEAR)
}

/// 把 PNG 解成 egui 要的 RGBA。
///
/// 关键：**不能假设源图是 RGBA**。`rsvg-convert` 遇到不透明的图会存成 RGB（每像素 3 字节），
/// 这时 buffer 是 w*h*3，而 `from_rgba_unmultiplied` 要 w*h*4——它的 assert 是 panic，
/// 不是返回错误，外面的 `unwrap_or_else` 兜不住，整个界面起不来。
/// 换一张 logo 就能踩到，所以这里用 png 自带的转换强制出 RGBA8，并再校验一次长度。
fn decode_icon(png_bytes: &[u8]) -> Option<egui::ColorImage> {
    let mut decoder = png::Decoder::new(png_bytes);
    decoder.set_transformations(
        png::Transformations::normalize_to_color8() | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;

    let (w, h) = (info.width as usize, info.height as usize);
    let want = w * h * 4;
    let got = &buf[..info.buffer_size()];
    if w == 0 || h == 0 || got.len() != want {
        return None;
    }
    Some(egui::ColorImage::from_rgba_unmultiplied([w, h], got))
}

/// 画表头，返回被点中的排序列（没点返回 None）。
///
/// 只有「应用」和「带宽」两列可点：前者按名字排，后者按当前带宽排；
/// 再点一次回到默认的累计流量顺序。
fn header_row(ui: &mut Ui, wave_w: f32, sort: SortBy) -> Option<SortBy> {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, theme::CHROME);
    let y = rect.center().y;
    let mut x = rect.left() + PAD_L;
    let mut clicked = None;

    for (label, w, right, col) in [
        ("应用", C_NAME, false, Some(SortBy::Name)),
        ("厂商", C_VENDOR, false, None),
        ("用户", C_USER, false, None),
        ("端口", C_PORT, false, None),
        ("上行", C_UP, true, None),
        ("下行", C_DOWN, true, None),
        ("带宽", C_BW, true, Some(SortBy::Rate)),
    ] {
        let active = col.is_some() && col == Some(sort);
        let color = if active { theme::TEXT } else { theme::FAINT };
        let align = if right {
            Align2::RIGHT_CENTER
        } else {
            Align2::LEFT_CENTER
        };
        let px = if right { x + w - 6.0 } else { x };
        ui.painter()
            .text(pos2(px, y), align, label, FontId::proportional(10.5), color);

        if let Some(target) = col {
            // 可点列整段都是热区，不用瞄准文字
            let hit = Rect::from_min_size(pos2(x, rect.top()), vec2(w, rect.height()));
            let resp = ui.interact(hit, ui.id().with(("head", label)), Sense::click());
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                // 点已经在用的那一列 = 退回默认顺序
                clicked = Some(if active { SortBy::Flow } else { target });
            }
            if active {
                // 排序标记紧挨着列名：左对齐列放文字右边，右对齐列放文字左边。
                // 原来右对齐列写成 px + 6，直接画到列外面去了（压到"网络占用"标题上）。
                let mx = if right { px - 24.0 } else { px + 24.0 };
                sort_mark(ui.painter(), mx, y, target == SortBy::Name, theme::TEXT);
            }
        }
        x += w;
    }
    let _ = wave_w;
    ui.painter().text(
        pos2(x + 12.0, y),
        Align2::LEFT_CENTER,
        "网络占用（近 1 分钟）",
        FontId::proportional(10.5),
        theme::FAINT,
    );
    clicked
}

/// 表头上的小三角：指示这一列正在排序，以及升/降。
fn sort_mark(p: &egui::Painter, x: f32, y: f32, ascending: bool, color: Color32) {
    let s = 3.0;
    let pts = if ascending {
        vec![pos2(x, y + s), pos2(x + s, y - s), pos2(x + 2.0 * s, y + s)]
    } else {
        vec![pos2(x, y - s), pos2(x + s, y + s), pos2(x + 2.0 * s, y - s)]
    };
    p.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
}

#[allow(clippy::too_many_arguments)]
fn cell_text(ui: &Ui, x: f32, y: f32, w: f32, text: &str, color: Color32, right: bool, size: f32) {
    let (pos, align) = if right {
        (pos2(x + w, y), Align2::RIGHT_CENTER)
    } else {
        (pos2(x, y), Align2::LEFT_CENTER)
    };
    // 手动截断：egui 的 painter.text 不做省略号，长文本会捅到下一列去。
    let shown = fit_text(text, w, size);
    ui.painter()
        .text(pos, align, shown, FontId::proportional(size), color);
}

fn cell_num(ui: &Ui, x: f32, y: f32, w: f32, text: &str, color: Color32) {
    // 右对齐贴住列右边界，数值变长只往左长，永远不会挤到前一列里去。
    ui.painter().text(
        pos2(x + w, y),
        Align2::RIGHT_CENTER,
        text,
        FontId::monospace(10.5),
        color,
    );
}

/// 一个字符在给定字号下的大致宽度。
///
/// ASCII 按 0.62×size 估（现行字体实测口径），其余（中文、CJK 标点、全角符号）
/// 按 1.0×size —— 按拉丁宽度数中文会让定宽列整列失守：`微信开发者工具` 这种
/// 名字用拉丁口径截到 20 字，实际画出来宽 240px，而列只有 154px，直接压到「厂商」上。
fn char_w(c: char, size: f32) -> f32 {
    if c.is_ascii() {
        size * 0.62
    } else {
        size
    }
}

/// 把文本截到 w 像素以内，超出部分用 ASCII `..` 收尾。
///
/// 不能用 `…`：它在 CJK 字体里是全角，宽度约翻倍，会把右边的状态列顶歪
/// （连接列表那一列早就是这个结论，这里统一口径）。
fn fit_text(s: &str, w: f32, size: f32) -> String {
    if s.chars().map(|c| char_w(c, size)).sum::<f32>() <= w {
        return s.to_string();
    }
    // 先给 ".." 留出位置，再往里塞字符，保证结果严格不超过 w。
    let budget = (w - 2.0 * char_w('.', size)).max(0.0);
    let mut used = 0.0;
    let mut out = String::new();
    for c in s.chars() {
        let cw = char_w(c, size);
        if used + cw > budget {
            break;
        }
        used += cw;
        out.push(c);
    }
    out.push_str("..");
    out
}

fn sparkline(ui: &Ui, rect: Rect, up: &[f64], down: &[f64]) {
    let painter = ui.painter();
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::SEP),
    );
    let max = up
        .iter()
        .chain(down.iter())
        .fold(1024.0_f64, |a, b| a.max(*b));
    let step = rect.width() / (WAVE_LEN - 1) as f32;

    for (vals, color) in [(up, theme::ACCENT), (down, theme::OK)] {
        let n = vals.len();
        if n < 2 {
            continue;
        }
        // 右对齐：最新采样永远贴着右边，数据不够时左边留白，波形不会横向伸缩。
        let x0 = rect.right() - (n - 1) as f32 * step;
        let mut prev: Option<Pos2> = None;
        for (i, v) in vals.iter().enumerate() {
            let h = ((v / max).clamp(0.0, 1.0) as f32) * rect.height();
            let p = pos2(x0 + i as f32 * step, rect.bottom() - h);
            if let Some(q) = prev {
                painter.line_segment([q, p], Stroke::new(1.2, color));
            }
            prev = Some(p);
        }
    }
}

/// 读数块里的一行：图标贴左、数值右对齐到单位区左侧、单位贴右端。
///
/// 三行共用同一块矩形，图标自然对齐成一竖列，数值右端也对齐成一竖列。
fn rate_line(p: &egui::Painter, block: Rect, row: usize, label: &str, bps: f64, color: Color32) {
    let (v, u) = human_rate(bps);
    let cy = block.top() + RATE_LINE_H * (row as f32 + 0.5);
    p.text(
        pos2(block.left(), cy),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(10.5),
        color,
    );
    // 数值右端、单位右端各自对齐到固定竖线。
    // 单位若是左对齐，"B/s"(3 字符) 和 "MB/s"(4 字符) 会让整行右端差一个字符宽，
    // 三行看着就参差——所以要两边都往右顶。
    p.text(
        pos2(block.right() - SLOT_UNIT, cy),
        Align2::RIGHT_CENTER,
        v,
        FontId::monospace(10.5),
        color,
    );
    p.text(
        pos2(block.right(), cy),
        Align2::RIGHT_CENTER,
        u,
        FontId::monospace(10.5),
        color,
    );
}

/// 总览波形：两条线叠画（上行蓝、下行绿）+ 三道淡网格。
///
/// 归一化用窗口内峰值，不写绝对刻度：这是「波动记录仪」，看的是形状和相对高低；
/// 绝对数在上面一行用等宽字写着，两边各司其职。
fn traffic_chart(p: &egui::Painter, rect: Rect, up: &[f64], down: &[f64]) {
    for f in [0.25, 0.5, 0.75] {
        let y = rect.bottom() - rect.height() * f;
        p.line_segment(
            [pos2(rect.left(), y), pos2(rect.right(), y)],
            Stroke::new(1.0, theme::SEP.gamma_multiply(0.45)),
        );
    }
    p.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::SEP),
    );

    let max = up
        .iter()
        .chain(down.iter())
        .fold(1024.0_f64, |a, b| a.max(*b));
    let step = rect.width() / (WAVE_LEN - 1) as f32;

    for (vals, color) in [(up, theme::ACCENT), (down, theme::OK)] {
        let n = vals.len();
        if n < 2 {
            continue;
        }
        let x0 = rect.right() - (n - 1) as f32 * step;
        let mut prev: Option<Pos2> = None;
        for (i, v) in vals.iter().enumerate() {
            let h = ((v / max).clamp(0.0, 1.0) as f32) * rect.height();
            let pt = pos2(x0 + i as f32 * step, rect.bottom() - h);
            if let Some(q) = prev {
                p.line_segment([q, pt], Stroke::new(1.4, color));
            }
            prev = Some(pt);
        }
    }
}

/// 只显示第一个端口，其余折成 +N。
/// 之前是「5672 25…」，那个 25 看起来像端口 25——省略号截断在数字列里会骗人。
fn ports_text(app: &AppNet) -> String {
    match app.listen_ports.first() {
        None => "—".into(),
        Some(first) => {
            let rest = app.listen_ports.len() - 1;
            if rest == 0 {
                first.to_string()
            } else {
                format!("{first} +{rest}")
            }
        }
    }
}

fn pid_list(pids: &[i32]) -> String {
    let mut s: Vec<String> = pids.iter().take(4).map(|p| p.to_string()).collect();
    if pids.len() > 4 {
        s.push("…".into());
    }
    s.join(" ")
}

fn short_exe(exe: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut s = if !home.is_empty() && exe.starts_with(&home) {
        exe.replacen(&home, "~", 1)
    } else {
        exe.to_string()
    };
    if s.chars().count() > 40 {
        let head: String = s.chars().take(18).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(18)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        s = format!("{head}…{tail}");
    }
    s
}

/// 详情卡里的「终端」窗体：比面板深一档的底 + 一道细边，靠等宽字体和紧行距成像。
fn terminal_frame() -> Frame {
    Frame::NONE
        .fill(MATRIX_BG)
        .stroke(Stroke::new(TERM_STROKE_W, MATRIX_DIM.gamma_multiply(0.55)))
        .inner_margin(Margin::symmetric(TERM_PAD_X, TERM_PAD_Y))
}

/// 「关闭进程」的二次确认状态机。
/// 杀进程不可逆，第一次点只上膛，3 秒内再点才开火；超时就自动卸下。
#[derive(Debug, PartialEq)]
enum KillStep {
    /// 上膛：记录到期时刻
    Arm(std::time::Instant),
    /// 开火
    Fire,
}

fn kill_step(
    armed: Option<&(String, std::time::Instant)>,
    key: &str,
    now: std::time::Instant,
) -> KillStep {
    match armed {
        Some((k, until)) if k == key && *until > now => KillStep::Fire,
        _ => KillStep::Arm(now + std::time::Duration::from_secs(3)),
    }
}

/// 详情卡里的动作图标。
#[derive(Clone, Copy, PartialEq)]
enum ActionIcon {
    /// 禁止符：圈 + 斜杠。表达「切断」。
    Ban,
    /// 圈 + 勾：表达「恢复 / 解除」。
    Check,
    /// 电源符：上方留缺口的圆弧 + 一根竖线。表达「关掉」。
    Power,
}

/// 圆弧上均匀取点（egui 没有现成的 arc，`Shape::line` 拼折线即可）。
fn arc_points(center: Pos2, radius: f32, start_deg: f32, end_deg: f32, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let a = (start_deg + (end_deg - start_deg) * t).to_radians();
            pos2(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect()
}

/// 画一个动作图标。线宽 1.5、端点圆头（`Shape::line` 自带），与窗口按钮同一支笔。
fn paint_action_icon(p: &egui::Painter, r: Rect, icon: ActionIcon, color: Color32) {
    let c = r.center();
    let stroke = Stroke::new(1.5, color);
    match icon {
        ActionIcon::Ban => {
            p.circle_stroke(c, 6.0, stroke);
            // 斜杠穿过整圈：禁止符的惯例是斜穿，不是斜撑在里面
            let d = 6.0 * std::f32::consts::FRAC_1_SQRT_2;
            p.line_segment([pos2(c.x - d, c.y + d), pos2(c.x + d, c.y - d)], stroke);
        }
        ActionIcon::Check => {
            p.circle_stroke(c, 6.0, stroke);
            p.line_segment(
                [pos2(c.x - 2.8, c.y + 0.1), pos2(c.x - 0.7, c.y + 2.2)],
                stroke,
            );
            p.line_segment(
                [pos2(c.x - 0.7, c.y + 2.2), pos2(c.x + 3.0, c.y - 2.3)],
                stroke,
            );
        }
        ActionIcon::Power => {
            // -60° → 240°（递增，经底部绕行）：缺口留在正上方，竖线从缺口穿进去。
            // 写成 300°→240° 递减会绕过顶部，缺口跑到下面，看着像下巴而不是电源键。
            p.add(egui::Shape::line(
                arc_points(c, 6.0, -60.0, 240.0, 24),
                stroke,
            ));
            p.line_segment([pos2(c.x, c.y - 8.5), pos2(c.x, c.y - 1.5)], stroke);
        }
    }
}

/// 详情卡里的动作按钮：左侧图标 + 文字，高 30，宽度按内容自适应。
///
/// 不用 `Button` 是因为要把图标和文字当成一组固定间距排版：`Button` 的图文混排
/// 会各自加 padding，两个按钮的图标位置对不齐。
fn action_button(
    ui: &mut Ui,
    icon: ActionIcon,
    label: &str,
    fg: Color32,
    fill: Color32,
    hint: &str,
) -> bool {
    let font = FontId::proportional(11.5);
    let tw = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), fg)
        .size()
        .x;
    const PAD: f32 = 11.0;
    const ICON: f32 = 14.0;
    const GAP: f32 = 7.0;
    let (rect, resp) =
        ui.allocate_exact_size(vec2(PAD + ICON + GAP + tw + PAD, 30.0), Sense::click());
    let bg = if resp.hovered() {
        mix_color(fill, Color32::WHITE, 0.07)
    } else {
        fill
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(4), bg);
    let icon_rect = Rect::from_center_size(
        pos2(rect.left() + PAD + ICON * 0.5, rect.center().y),
        vec2(ICON, ICON),
    );
    paint_action_icon(p, icon_rect, icon, fg);
    p.text(
        pos2(rect.left() + PAD + ICON + GAP, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        fg,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.on_hover_text(hint).clicked()
}

/// 标题栏右侧的窗口按钮。手绘，不依赖字体。
#[derive(Clone, Copy, PartialEq)]
enum WinBtn {
    Min,
    Max,
    Close,
    /// 收进火柴盒（与浮窗右上角那个「弹出去」图标成对）
    Mini,
}

fn win_button(ui: &mut Ui, kind: WinBtn) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(28.0, 26.0), Sense::click());
    let bg = if resp.hovered() {
        if kind == WinBtn::Close {
            Color32::from_rgb(0xc0, 0x3a, 0x3a)
        } else {
            theme::ROW_HOVER
        }
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    if bg != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(2), bg);
    }
    let c = if resp.hovered() {
        theme::TEXT
    } else {
        theme::DIM
    };
    let stroke = Stroke::new(1.2, c);
    let r = rect.shrink(9.0);
    match kind {
        WinBtn::Min => {
            p.line_segment(
                [pos2(r.left(), r.center().y), pos2(r.right(), r.center().y)],
                stroke,
            );
        }
        WinBtn::Max => {
            p.rect_stroke(r, CornerRadius::same(0), stroke, StrokeKind::Inside);
        }
        WinBtn::Close => {
            p.line_segment([r.left_top(), r.right_bottom()], stroke);
            p.line_segment([r.right_top(), r.left_bottom()], stroke);
        }
        WinBtn::Mini => {
            // 中心实心块 + 四个角标（取景框）。块被框在四角里 = 收进火柴盒；
            // 浮窗那个是「同一个块 + 四角向外的射线」= 弹出去。两块互为反相，成套。
            //
            // 不用完整方框：那样跟旁边的「最大化」空方框几乎一样，一眼分不出。
            let ctr = r.center();
            let half = r.height() * 0.26;
            p.rect_filled(
                Rect::from_center_size(ctr, vec2(half * 2.0, half * 2.0)),
                CornerRadius::same(0),
                c,
            );
            let arm = r.height() * 0.30;
            let off = vec2(r.width() * 0.5, r.height() * 0.5);
            for (sx, sy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let corner = pos2(ctr.x + sx * off.x, ctr.y + sy * off.y);
                p.line_segment([corner, pos2(corner.x - sx * arm, corner.y)], stroke);
                p.line_segment([corner, pos2(corner.x, corner.y - sy * arm)], stroke);
            }
        }
    }
    resp.clicked()
}

/// 灯的脉冲强度：点亮那一刻是 1，之后按 LED 余电衰减，过完 BLINK_MS 归零。
///
/// 用指数衰减而不是线性：二极管断电后亮度是先快后慢掉的，
/// 线性看起来像「有人在慢慢调光」，不像灯。
fn blink_level(at: Option<std::time::Instant>, now: std::time::Instant) -> f32 {
    let Some(t0) = at else { return 0.0 };
    let ms = now.saturating_duration_since(t0).as_millis() as f32;
    if ms >= BLINK_MS {
        return 0.0;
    }
    (-4.0 * (ms / BLINK_MS)).exp()
}

/// 两个颜色按 t 混合（0 = 全 a，1 = 全 b）。
fn mix_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| {
        (x as f32 + (y as f32 - x as f32) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// 灯泡颜色：**不亮就是深灰**，亮起来才是方向色（浅蓝 / 浅绿）。
///
/// 亮色往白提三成五：真实的二极管点亮时中心发白，但还会留着本来的色相——
/// 提太多两盏灯就白成一片、分不出谁在闪；不提又暗得像没通电。
fn lamp_color(dir: Color32, blink: f32) -> Color32 {
    let lit = mix_color(dir, Color32::WHITE, 0.35);
    mix_color(LAMP_OFF, lit, blink.clamp(0.0, 1.0))
}

/// 底栏的方向指示：一个小灯 + 文字，纯文字可点，没有按钮的框和底色。
///
/// 灯：当前终端按哪个方向排就亮绿，另一个是深灰。
/// 文字：当前方向满亮，另一个淡一档。
fn dir_chip(ui: &mut Ui, label: &str, selected: bool, color: Color32, blink: f32) -> bool {
    let font = FontId::proportional(10.5);
    // 先量文字宽度：控件按「灯 + 文字」的实际宽度分配，
    // 文字右端才能真的贴住控件右边界（写死宽度的话右边会留一截空白，
    // 看着就跟上面的 terminal 窗体对不齐了）。
    let tw = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), color)
        .size()
        .x;
    let (rect, resp) = ui.allocate_exact_size(vec2(tw + 13.0, 16.0), Sense::click());
    let p = ui.painter();
    let cy = rect.center().y;
    // 灯只表达「这个方向有没有在动」：
    //   熄灭（深灰）= 没数据；亮起（浅蓝 / 浅绿）= 刚有数据，闪一下再灭。
    // 「当前按哪个方向排」由文字亮度表达（选中满亮、未选压暗），不占灯。
    let lamp = lamp_color(color, blink);
    let c = pos2(rect.left() + 4.0, cy);
    if blink > 0.02 {
        // 光晕：两层——外圈散、内圈紧。单层要么像描边、要么糊成一块。
        p.circle_filled(c, 2.6 + 3.2 * blink, color.gamma_multiply(0.14 * blink));
        p.circle_filled(c, 2.6 + 1.9 * blink, color.gamma_multiply(0.28 * blink));
    }
    // 点亮时整颗都涨一点：二极管亮起来是「整颗发光」，不只是换个颜色
    p.circle_filled(c, 2.6 + 1.3 * blink, lamp);
    // 文字右对齐到控件右边
    let fg = if selected || resp.hovered() {
        color
    } else {
        color.gamma_multiply(0.55)
    };
    let g = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    p.galley(pos2(rect.right() - tw, cy - g.size().y / 2.0), g, fg);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.on_hover_text("按这个方向排序").clicked()
}

/// 表格此刻实际显示的行：先过筛子，再按当前排序方式排。
/// 键盘导航和表格绘制共用这一份，两处顺序不会再分叉
/// （踩过：点了表头改名序，按 ↓ 却按采集端的顺序跳）。
fn visible_apps<'a>(
    apps: &'a [AppNet],
    q: &str,
    only_active: bool,
    only_others: bool,
    by: SortBy,
    frozen: &HashMap<String, f64>,
) -> Vec<&'a AppNet> {
    let mut list: Vec<&AppNet> = apps
        .iter()
        .filter(|a| matches_filter(a, q, only_active, only_others))
        .collect();
    sort_apps(&mut list, by, frozen);
    list
}

/// 三档安全级别滑块（低 / 中 / 高）。点击或拖动都会换档。
///
/// 返回「指针此刻落在的档」，调用方只在**跨档**时下发命令——拖动经过三档最多发两次，
/// 不会每帧重建 nft 表。
fn level_switch(ui: &mut Ui, cur: SecurityLevel) -> Option<SecurityLevel> {
    const SEG: f32 = 30.0;
    const H: f32 = 16.0;
    let levels = [
        SecurityLevel::Low,
        SecurityLevel::Medium,
        SecurityLevel::High,
    ];
    let (rect, resp) = ui.allocate_exact_size(vec2(SEG * 3.0, H), Sense::click_and_drag());
    let p = ui.painter();
    // 轨道
    p.rect_filled(rect, CornerRadius::same(8), theme::FIELD);
    // 当前档的底块（先画块、再画字，字才压在块上）
    let idx = levels.iter().position(|l| *l == cur).unwrap_or(1);
    let sel = Rect::from_min_size(
        pos2(rect.left() + SEG * idx as f32 + 1.0, rect.top() + 1.0),
        vec2(SEG - 2.0, H - 2.0),
    );
    p.rect_filled(sel, CornerRadius::same(7), theme::ROW_SEL);
    for (i, lv) in levels.iter().enumerate() {
        p.text(
            pos2(rect.left() + SEG * (i as f32 + 0.5), rect.center().y),
            Align2::CENTER_CENTER,
            lv.label(),
            FontId::proportional(10.5),
            if *lv == cur {
                theme::TEXT
            } else {
                theme::FAINT
            },
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let resp = resp.on_hover_text(cur.desc());
    if !(resp.clicked() || resp.dragged()) {
        return None;
    }
    let x = resp.interact_pointer_pos()?.x;
    let i = (((x - rect.left()) / SEG).floor() as i32).clamp(0, 2) as usize;
    Some(levels[i])
}

/// 按当前排序方式整理可见行。
/// Flow 不动——采集端已经按累计流量排好，那是稳定的默认顺序。
fn sort_apps(list: &mut [&AppNet], by: SortBy, frozen: &HashMap<String, f64>) {
    match by {
        SortBy::Flow => {}
        SortBy::Name => list.sort_by_key(|a| a.name.to_lowercase()),
        // 用点表头那一刻冻下来的值排序，不用实时 bps：实时值每秒都在变，
        // 行序跟着跳，用户点按钮时会点到已经移位的那一行。
        // 点之后才出现的应用不在冻结表里，退回它自己的实时值（只影响新行插在哪）。
        SortBy::Rate => list.sort_by(|a, b| {
            let va = frozen.get(&a.key).copied().unwrap_or_else(|| a.bps());
            let vb = frozen.get(&b.key).copied().unwrap_or_else(|| b.bps());
            vb.total_cmp(&va)
        }),
    }
}

/// 一行是否通过筛选。q 已转小写；空 q 表示不按关键词筛。
fn matches_filter(a: &AppNet, q: &str, only_active: bool, only_others: bool) -> bool {
    if only_active && a.bps() < 1.0 {
        return false;
    }
    if only_others && a.mine {
        return false;
    }
    if q.is_empty() {
        return true;
    }
    a.name.to_lowercase().contains(q)
        || a.vendor.to_lowercase().contains(q)
        || a.user.to_lowercase().contains(q)
}

/// 顶栏的小筛选开关。选中态用亮底，跟普通按钮区分得开。
fn filter_chip(ui: &mut Ui, label: &str, on: &mut bool) {
    let (fg, fill) = if *on {
        (theme::TEXT, theme::ROW_SEL)
    } else {
        (theme::FAINT, theme::FIELD)
    };
    if ui
        .add(
            Button::new(RichText::new(label).size(10.5).color(fg))
                .fill(fill)
                .min_size(vec2(50.0, 20.0)),
        )
        .clicked()
    {
        *on = !*on;
    }
}

/// 页签按钮：选中态用暗绿底 + 荧光绿字，未选中压成灰。返回是否被点。
fn tab_button(ui: &mut Ui, name: &str, n: usize, active: bool, w: f32) -> bool {
    let (fg, fill) = if active {
        (MATRIX, MATRIX_TAB_ON)
    } else {
        (theme::FAINT, Color32::from_rgb(0x1e, 0x1e, 0x1e))
    };
    ui.add(
        Button::new(
            RichText::new(format!("{name} {n}"))
                .monospace()
                .size(10.5)
                .color(fg),
        )
        .fill(fill)
        .min_size(vec2(w, 18.0)),
    )
    .on_hover_text("点击切换 tcp / udp")
    .clicked()
}

/// tcp / udp 合成一个按钮之后，点一下换一边。
fn next_tab(t: ConnTab) -> ConnTab {
    match t {
        ConnTab::Tcp => ConnTab::Udp,
        ConnTab::Udp => ConnTab::Tcp,
    }
}

/// 一条连接的三段内容：本地端口、对端、状态。
/// 定长截断在这里做，绘制只管摆位置——保证竖列不会因为某条 IPv6 而歪。
fn conn_parts(c: &Conn) -> (String, String, String) {
    let port = if c.local_port == 0 {
        "*".to_string()
    } else {
        c.local_port.to_string()
    };
    // 对端收窄到 16 字符：腾出的宽度给行尾那一列速率，
    // 否则终端里只有端口和状态，切换方向时用户看不出任何区别。
    // 域名拿到了就显示域名：对人和 agent 来说，IP:443 都不是「在跟谁说话」。
    // 本地端口在最左边那一列已经有了，这里只放名字。
    let peer = if c.domain.is_empty() {
        peer_text(&c.peer, 16)
    } else {
        peer_text(&c.domain, 16)
    };
    // 状态压到 3 字符（EST/CLO/SYN/LIS/UNC）：腾出的宽度给两个方向的速率，
    // 一列一列切的话，空闲连接两个方向都是 0，切换等于没变化。
    let state: String = short_state(&c.state).chars().take(3).collect();
    (port, peer, state)
}

/// 对端地址截到固定字符数，用 ASCII 的 `..` 收尾。
/// 不能用 `…`：它在 CJK 字体里是全角，宽度翻倍，会把右边的状态列顶歪。
fn peer_text(peer: &str, max: usize) -> String {
    if peer.chars().count() <= max {
        return peer.to_string();
    }
    let mut s: String = peer.chars().take(max - 2).collect();
    s.push_str("..");
    s
}

/// 详情卡里的端口：多于 4 个就折叠，否则一串逗号会把整行撑爆。
fn ports_detail(ports: &[u16]) -> String {
    if ports.is_empty() {
        return "—".to_string();
    }
    let head: Vec<String> = ports.iter().take(4).map(|p| p.to_string()).collect();
    if ports.len() <= 4 {
        head.join(", ")
    } else {
        format!("{} 等 {} 个", head.join(", "), ports.len())
    }
}

/// 包数的短格式：1234 → `1.2k`，免得顶栏被一串数字撑开。
fn compact_num(n: u64) -> String {
    if n < 1000 {
        n.to_string()
    } else if n < 1_000_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    }
}

/// 终端行尾的速率：短到只占 6 列。0 显示成 `-`，免得一串 0 晃眼。
fn rate_short(bps: f64) -> String {
    if bps < 1.0 {
        return "-".to_string();
    }
    if bps < 1000.0 {
        format!("{bps:.0}B")
    } else if bps < 1_000_000.0 {
        format!("{:.0}K", bps / 1000.0)
    } else {
        format!("{:.1}M", bps / 1_000_000.0)
    }
}

/// 详情卡内容到卡片边缘的留白。左右与底部用同一个值，
/// terminal 的左右边距（详情卡 margin 12）与底边距才对齐。
const DETAIL_MARGIN: i8 = 12;

/// 连接行的列布局（相对终端内容左缘）。绘制与测试共用同一组数：
/// 改这里就等于改「哪一列在哪」，不会出现测试和实际各说各话。
/// 连接行行高，以及终端窗体的固定内容高度（12 行）。
/// 19.5 逻辑像素一行——再密一点在 2x 屏上就分不清行界。
const CONN_ROW_H: f32 = 13.0;
const TERM_BODY_H: f32 = CONN_ROW_H * 12.0;

/// terminal 窗体的内边距与描边宽度。
/// TERM_FRAME_H 是窗体在详情卡里实际占掉的高度：内容 12 行 +
/// 上下内边距 6+6 + 上下描边 1+1，底部 spacer 拿它反推该留多少空档。
const TERM_PAD_X: i8 = 7;
const TERM_PAD_Y: i8 = 6;
const TERM_STROKE_W: f32 = 1.0;
const TERM_FRAME_H: f32 = TERM_BODY_H + TERM_PAD_Y as f32 * 2.0 + TERM_STROKE_W * 2.0;

const PEER_X: f32 = 48.0;
const PEER_W: f32 = 96.0;
const STATE_W: f32 = 26.0;
const UP_X: f32 = 176.0;
const DOWN_X: f32 = 214.0;

/// 画一行连接：四段各自定位、各自上色，形成终端里那种分栏。
///
/// 颜色跟着终端当前的方向走：按下行排时是 Matrix 绿，按上行排时是波形的蓝。
/// 这样「看下载」和「看上传」两种视角不只是顺序不同，整块终端的色调也跟着变。
fn conn_row(ui: &mut Ui, c: &Conn, sort: ConnSort) {
    let (main, dim) = match sort {
        ConnSort::Up => (theme::ACCENT, theme::ACCENT.gamma_multiply(0.55)),
        ConnSort::Down => (MATRIX, MATRIX_DIM),
    };
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 13.0), Sense::hover());
    let p = ui.painter();
    let cy = rect.center().y;
    let x = rect.left();
    let (port, peer, state) = conn_parts(c);
    let mono = FontId::monospace(10.5);
    p.text(
        pos2(x + 26.0, cy),
        Align2::RIGHT_CENTER,
        port,
        mono.clone(),
        main,
    );
    p.text(
        pos2(x + 30.0, cy),
        Align2::LEFT_CENTER,
        "->",
        mono.clone(),
        dim,
    );
    // 对端列定宽 96px、状态列从 x+146 起。原来对端只按「16 个字符」收窄，
    // 而 16 字符在 10.5px 等宽里是 104px —— 比列宽宽 2px，长地址会直接顶到状态上，
    // 屏幕上就是 `218.11.15.33:443EST` 这种粘在一起的样子。改成按像素截断，两套口径合一。
    p.text(
        pos2(x + 48.0, cy),
        Align2::LEFT_CENTER,
        fit_text(&peer, PEER_W, 10.5),
        mono.clone(),
        main,
    );
    // 状态列 26px（放得下 CLOSEW 的 4 字符），再长也只会收成 `..`，不会挤到速率列
    p.text(
        pos2(x + PEER_X + PEER_W + 2.0, cy),
        Align2::LEFT_CENTER,
        fit_text(&state, STATE_W, 10.5),
        mono.clone(),
        dim,
    );

    // 两个方向的速率同时显示，当前排序方向的那一列用亮色，另一列压暗。
    // 这样每行信息是完整的，切换时也能明显看出「现在在看哪一边」。
    let up_col = if sort == ConnSort::Up {
        theme::ACCENT
    } else {
        theme::ACCENT.gamma_multiply(0.4)
    };
    let down_col = if sort == ConnSort::Down {
        MATRIX
    } else {
        MATRIX.gamma_multiply(0.4)
    };
    p.text(
        pos2(x + UP_X, cy),
        Align2::LEFT_CENTER,
        format!("↑{}", rate_short(c.up_bps)),
        mono.clone(),
        up_col,
    );
    p.text(
        pos2(x + DOWN_X, cy),
        Align2::LEFT_CENTER,
        format!("↓{}", rate_short(c.down_bps)),
        mono,
        down_col,
    );
}

/// 分组头补到固定宽度，右端对齐——否则 tcp 组和 udp 组的横线收在两种位置。
/// 全名装不下 6 列，用终端里通行的缩写（CLOSE-WAIT → CLOSEW）。
fn short_state(s: &str) -> &str {
    match s {
        "TIME-WAIT" => "TIMEW",
        "CLOSE-WAIT" => "CLOSEW",
        "FIN-WAIT-1" => "FINW1",
        "FIN-WAIT-2" => "FINW2",
        "LAST-ACK" => "LASTAK",
        "SYN-SENT" => "SYNSNT",
        "SYN-RECV" => "SYNREC",
        "CLOSING" => "CLOSIN",
        other => other,
    }
}

fn kv(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).size(11.0).color(theme::FAINT));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).size(11.0).color(theme::DIM));
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppNet;

    fn snapshot(privileged: bool) -> Snapshot {
        Snapshot {
            ts: 1,
            privileged,
            apps: vec![
                AppNet {
                    key: "k1".into(),
                    name: "curl".into(),
                    vendor: "curl 项目".into(),
                    uid: 1000,
                    user: "skynet".into(),
                    mine: true,
                    conns: 1,
                    up_bps: 100.0,
                    down_bps: 200.0,
                    ..Default::default()
                },
                AppNet {
                    key: "k2".into(),
                    name: "sshd".into(),
                    vendor: "OpenSSH".into(),
                    uid: 0,
                    user: "root".into(),
                    mine: false,
                    conns: 1,
                    ..Default::default()
                },
            ],
            error: None,
            security_level: SecurityLevel::Medium,
            blocked_pkts: 0,
            blocked_bytes: 0,
            high_risk_guard: true,
            rule_count: 0,
            notice: None,
        }
    }

    fn frame(ctx: &egui::Context, s: &mut Sentinel, events: Vec<egui::Event>) {
        let mut raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1180.0, 720.0))),
            ..Default::default()
        };
        raw.events = events;
        let mut out = ctx.run_ui(raw, |ui| s.draw(ui));
        // 测试里没人上传贴图，不清掉会在 Drop 时断言 panic
        out.textures_delta.clear();
    }

    /// 列表只负责选：点一行就选中它，不再有开关按钮。
    /// 换 logo 踩到的坑：不透明的 PNG 会被存成 RGB，而加载代码原来硬假设 RGBA，
    /// `from_rgba_unmultiplied` 当场 panic，界面起不来。两种都要能解。
    #[test]
    fn decode_icon_accepts_rgb_and_rgba_png() {
        let make = |color: png::ColorType, channels: usize| {
            let mut out = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut out, 8, 8);
                enc.set_color(color);
                enc.set_depth(png::BitDepth::Eight);
                let mut w = enc.write_header().unwrap();
                w.write_image_data(&vec![0x40u8; 8 * 8 * channels]).unwrap();
            }
            out
        };

        let rgb = decode_icon(&make(png::ColorType::Rgb, 3)).expect("RGB PNG 必须能解");
        assert_eq!(rgb.size, [8, 8]);
        let rgba = decode_icon(&make(png::ColorType::Rgba, 4)).expect("RGBA PNG 必须能解");
        assert_eq!(rgba.size, [8, 8]);

        // 内置的那张也要能解（防止真图标坏了却没人发现）
        assert!(decode_icon(include_bytes!("../assets/icon-64.png")).is_some());

        // 垃圾数据只能返回 None，绝不能 panic
        assert!(decode_icon(b"not a png").is_none());
    }

    #[test]
    fn clicking_a_row_selects_it() {
        let ctx = egui::Context::default();
        let mut s = Sentinel::for_test(snapshot(false));
        frame(&ctx, &mut s, vec![]);
        // 第二行的中心：标题栏 34 + 工具栏 46 + 总览 96 + 间距 6 + 表头 24 + 行高 32 * 1.5。
        // 这几段高度都是写死的常量，改布局时必须同步改这里。
        let pos = pos2(300.0, 34.0 + 46.0 + 96.0 + 6.0 + 24.0 + 32.0 * 1.5);
        let btn = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut s, vec![egui::Event::PointerMoved(pos)]);
        frame(&ctx, &mut s, vec![btn(true)]);
        frame(&ctx, &mut s, vec![btn(false)]);
        assert_eq!(s.selected.as_deref(), Some("k2"), "点第二行应该选中 k2");
    }

    /// 字段定长：对端最多 21 字符、状态最多 6 字符，否则竖列会歪。
    /// 连接行的列不许互相压盖：这是「详情卡错位」的直接判据。
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn conn_row_columns_do_not_overlap() {
        // 对端列结束 + 2px 间隙之后才是状态列，状态列结束之后才是速率列
        assert!(
            PEER_X + PEER_W + 2.0 + STATE_W <= UP_X,
            "对端/状态/上行三列区间重叠：{} + {} + 2 + {} > {}",
            PEER_X,
            PEER_W,
            STATE_W,
            UP_X
        );
        assert!(UP_X < DOWN_X, "上行列必须在上行左边");

        // 再长的对端，截断之后也必须落在列宽内（含 IPv6 与域名两种极端）
        for peer in [
            "218.11.15.33:443",
            "2409:8c00:8401:abcd:ffff::1:443",
            "slardar-bd.feishu.cn.queniukw.com",
        ] {
            let out = fit_text(peer, PEER_W, 10.5);
            let w: f32 = out.chars().map(|c| char_w(c, 10.5)).sum();
            assert!(w <= PEER_W, "{peer} 截断成 {out} 后仍超宽 {w} > {PEER_W}");
        }

        // 最长的状态（CLOSEW = 6 字符）也必须收进状态列
        let out = fit_text("CLOSEW", STATE_W, 10.5);
        let w: f32 = out.chars().map(|c| char_w(c, 10.5)).sum();
        assert!(w <= STATE_W, "状态 {out} 超宽 {w} > {STATE_W}");
    }

    /// TERM_FRAME_H 是底部 spacer 反推「该留多少空档」的依据，必须和
    /// terminal_frame().show 实际占掉的高度一致，否则底边距会对不齐。
    #[test]
    fn terminal_frame_height_matches_constant() {
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(300.0, 400.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            let resp = terminal_frame().show(ui, |ui| {
                ui.set_min_height(TERM_BODY_H);
                ui.set_max_height(TERM_BODY_H);
                ui.label(RichText::new("x").monospace());
            });
            assert_eq!(
                resp.response.rect.height(),
                TERM_FRAME_H,
                "terminal 窗体高度必须与 spacer 反推用的常量一致"
            );
        });
        // 测试里没人上传贴图，不清掉会在 Drop 时断言 panic
        out.textures_delta.clear();
    }

    /// 从实际渲染出的 shape 里量边距：详情卡底色（DOCK）框 vs 终端底色（MATRIX_BG）框。
    /// 三边（左/右/底）必须都是 DETAIL_MARGIN，终端才不会悬空。
    #[test]
    fn terminal_sits_flush_with_the_detail_card() {
        fn collect(shape: &egui::Shape, out: &mut Vec<(Rect, Color32)>) {
            match shape {
                egui::Shape::Rect(r) => out.push((r.rect, r.fill)),
                egui::Shape::Vec(v) => {
                    for s in v {
                        collect(s, out);
                    }
                }
                _ => {}
            }
        }
        fn biggest(rects: &[(Rect, Color32)], fill: Color32) -> Option<Rect> {
            rects
                .iter()
                .filter(|(_, c)| *c == fill)
                .map(|(r, _)| *r)
                .max_by(|a, b| (a.width() * a.height()).total_cmp(&(b.width() * b.height())))
        }

        let ctx = egui::Context::default();
        // 列表里得有连接：空列表时终端框按文字收缩，量不出「左右边距」。
        let mut snap = snapshot(false);
        snap.apps[0].conns = 2;
        snap.apps[0].conn_list = vec![
            Conn {
                proto: "tcp".into(),
                local_port: 443,
                peer: "1.2.3.4:443".into(),
                state: "ESTAB".into(),
                ..Default::default()
            },
            Conn {
                proto: "tcp".into(),
                local_port: 51000,
                peer: "api.github.com:443".into(),
                state: "ESTAB".into(),
                ..Default::default()
            },
        ];
        let mut s = Sentinel::for_test(snap);
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1180.0, 720.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| s.draw(ui));
        let mut rects = Vec::new();
        for cs in &out.shapes {
            collect(&cs.shape, &mut rects);
        }
        out.textures_delta.clear();

        let dock = biggest(&rects, theme::DOCK).expect("详情卡底色没画出来");
        let term = biggest(&rects, MATRIX_BG).expect("终端窗体底色没画出来");

        let left = term.left() - dock.left();
        let right = dock.right() - term.right();
        let bottom = dock.bottom() - term.bottom();
        println!(
            "详情卡 x {:.1}..{:.1} y {:.1}..{:.1}",
            dock.left(),
            dock.right(),
            dock.top(),
            dock.bottom()
        );
        println!(
            "终端   x {:.1}..{:.1} y {:.1}..{:.1}",
            term.left(),
            term.right(),
            term.top(),
            term.bottom()
        );
        println!("边距 左={left:.1} 右={right:.1} 底={bottom:.1}");

        // 三边必须同宽：左/右是 DETAIL_MARGIN + 详情卡描边 1，底也得跟它们一样。
        // 只比三边是否一致，能钉住「底边悬空」这类回退，又不被描边占位偶然影响。
        assert!(
            (left - right).abs() < 0.5,
            "左右边距不对称：左 {left} / 右 {right}"
        );
        assert!(
            (bottom - left).abs() < 0.5,
            "底边距 {bottom} 应等于左右边距 {left}（否则终端悬空）"
        );
        assert!(
            (left - (DETAIL_MARGIN as f32 + 1.0)).abs() < 0.5,
            "边距 {left} 应为 DETAIL_MARGIN({DETAIL_MARGIN}) + 描边 1"
        );
        assert_eq!(term.height(), TERM_FRAME_H, "终端高度不变");
    }

    #[test]
    fn conn_parts_are_fixed_width() {
        let a = Conn {
            local_port: 80,
            peer: "1.2.3.4:443".into(),
            state: "ESTAB".into(),
            ..Default::default()
        };
        let b = Conn {
            local_port: 45678,
            peer: "2408:8207:1234:5678:abcd:ef01:2345:6789:443".into(),
            state: "CLOSE-WAIT".into(),
            ..Default::default()
        };
        let (pa, peer_a, sa) = conn_parts(&a);
        let (pb, peer_b, sb) = conn_parts(&b);
        assert_eq!(pa, "80");
        assert_eq!(pb, "45678");
        assert!(peer_a.chars().count() <= 16 && peer_b.chars().count() <= 16);
        assert_eq!(sa, "EST");
        assert_eq!(sb, "CLO"); // 压到 3 列，给两个方向的速率腾位置
        assert!(peer_a.is_ascii() && peer_b.is_ascii());
        assert!(sa.is_ascii() && sb.is_ascii());
    }

    /// 有域名就对端列显示域名，没有才显示 IP；两者都受 16 列限制。
    /// 这一条是「IP:443 对人和 agent 都没意义」的落地检查。
    #[test]
    fn conn_row_prefers_domain_over_ip() {
        let mut c = Conn {
            proto: "tcp".into(),
            local_port: 51000,
            peer: "20.205.243.168:443".into(),
            state: "ESTAB".into(),
            domain: "api.github.com".into(),
            ..Default::default()
        };
        let (port, peer, state) = conn_parts(&c);
        assert_eq!(port, "51000");
        assert_eq!(peer, "api.github.com", "有域名就不该再显示 IP");
        assert_eq!(state, "EST");

        // 域名很长时按同一套 ASCII 规则截断
        c.domain = "a-very-long-subdomain.some-cdn-provider.example.com".into();
        let (_, peer, _) = conn_parts(&c);
        assert!(peer.chars().count() <= 16, "{peer}");
        assert!(peer.ends_with("..") && peer.is_ascii(), "{peer}");

        // 没有域名就退回 IP:端口（18 字符 → 截到 16 并加 ..）
        c.domain.clear();
        let (_, peer, _) = conn_parts(&c);
        assert_eq!(peer, "20.205.243.168..");
    }

    /// 回归：QA 旋钮不能长期劫持选中项。
    /// 曾经的 bug——pinned 每帧把 selected 按回同一个应用，用户点谁都在下一帧跳回去。
    #[test]
    fn pinned_lets_go_after_one_frame() {
        let snap = snapshot(false); // k1=curl, k2=sshd
        let mut s = Sentinel::for_test(snap.clone());
        s.pinned = Some("sshd".into());
        s.sync_selection();
        assert_eq!(s.selected.as_deref(), Some("k2"), "第一次应当认 pinned");
        assert!(s.pinned.is_none(), "认过之后必须清空，否则会一直劫持");

        // 用户改成点 k1
        s.selected = Some("k1".into());
        s.user_picked = true;
        s.sync_selection();
        assert_eq!(s.selected.as_deref(), Some("k1"), "用户的选择不能被翻回去");
    }

    /// 没有 pinned 时默认跟第一行；用户点过之后就不再自动跟。
    #[test]
    fn selection_follows_first_row_only_until_user_picks() {
        let snap = snapshot(false);
        let mut s = Sentinel::for_test(snap.clone());
        s.sync_selection();
        assert_eq!(s.selected.as_deref(), Some("k1"));

        s.selected = Some("k2".into());
        s.user_picked = true;
        s.sync_selection();
        assert_eq!(s.selected.as_deref(), Some("k2"));
    }

    /// 关进程必须点两次：第一次只上膛，3 秒内再点才开火；换个应用或超时都要重新上膛。
    #[test]
    fn kill_needs_two_clicks_and_expires() {
        let now = std::time::Instant::now();
        // 从没点过 → 上膛
        match kill_step(None, "k1", now) {
            KillStep::Arm(until) => assert!(until > now + std::time::Duration::from_secs(2)),
            KillStep::Fire => panic!("第一次点不该开火"),
        }
        // 已上膛且未过期 → 开火
        let armed = ("k1".to_string(), now + std::time::Duration::from_secs(2));
        assert_eq!(kill_step(Some(&armed), "k1", now), KillStep::Fire);
        // 已过期 → 重新上膛
        let expired = ("k1".to_string(), now - std::time::Duration::from_millis(1));
        assert!(matches!(
            kill_step(Some(&expired), "k1", now),
            KillStep::Arm(_)
        ));
        // 上膛的是别的应用 → 不能替它开火
        assert!(matches!(
            kill_step(Some(&armed), "k2", now),
            KillStep::Arm(_)
        ));
    }

    /// 关窗口的行为。这条判错了就是「关了窗口再也找不到」或者「想常驻却退出了」。
    ///
    /// 三种情况：
    ///   有托盘            → 收进托盘
    ///   没托盘但有浮窗    → 也只收起（浮窗就是「还在跑」的证据，不能骗人）
    ///   都没              → 只能真退出（否则没办法把窗口叫回来）
    #[test]
    fn close_hides_when_tray_or_mini_mode_exists() {
        let mut app = Sentinel::for_test(Snapshot::default());
        app.tray = None;
        // 无托盘、大窗形态：没有任何常驻入口 → 只能退出
        assert_eq!(
            app.close_action(),
            CloseAction::Exit,
            "既没托盘也不是火柴盒，关掉就再也叫不回来了"
        );

        // 火柴盒形态：关窗只收起（实际走的是"回大窗"那条分支）
        app.mini_mode = true;
        assert_eq!(
            app.close_action(),
            CloseAction::Hide,
            "小窗还在时不能把整个防护关掉"
        );
        app.mini_mode = false;

        // 有托盘（大窗形态也一样收进去）
        let (_tx, rx) = std::sync::mpsc::channel();
        app.tray = Some(crate::tray::Tray::for_test(rx));
        assert_eq!(app.close_action(), CloseAction::Hide, "有托盘时应收进去");

        // 托盘菜单点了退出
        app.quitting = true;
        assert_eq!(app.close_action(), CloseAction::Exit, "主动退出时不能拦");
    }

    /// 灯的脉冲：点亮瞬间最亮，之后指数衰减，过完 BLINK_MS 必须归零。
    /// 不归零的话灯会常亮，而且刷新率会一直挂在 60fps。
    #[test]
    fn blink_decays_like_an_led_pulse() {
        let now = std::time::Instant::now();
        assert_eq!(blink_level(None, now), 0.0, "没动过就完全不亮");
        assert_eq!(blink_level(Some(now), now), 1.0, "点亮那一刻是满亮");

        let half = now - std::time::Duration::from_millis((BLINK_MS / 2.0) as u64);
        let v = blink_level(Some(half), now);
        assert!(v > 0.1 && v < 0.35, "半程应衰减到一成多，实际 {v}");

        let done = now - std::time::Duration::from_millis(BLINK_MS as u64);
        assert_eq!(blink_level(Some(done), now), 0.0, "脉冲过完必须归零");
        // 时钟回拨（未来时刻）不能算出负值或大于 1
        let future = now + std::time::Duration::from_millis(10);
        assert!((0.0..=1.0).contains(&blink_level(Some(future), now)));
    }

    /// 灯不亮时必须是深灰（熄灭），亮起时才是方向色（浅蓝 / 浅绿）。
    #[test]
    fn lamp_is_dark_when_off_and_direction_colored_when_lit() {
        // 熄灭：两盏都一个样，不表达方向
        assert_eq!(lamp_color(theme::ACCENT, 0.0), LAMP_OFF);
        assert_eq!(lamp_color(theme::OK, 0.0), LAMP_OFF);
        assert!(LAMP_OFF.r() < 0x60, "熄灭要够暗：{LAMP_OFF:?}");

        // 亮起：上行仍偏蓝、下行仍偏绿，而且比熄灭亮得多
        let blue = lamp_color(theme::ACCENT, 1.0);
        let green = lamp_color(theme::OK, 1.0);
        assert!(
            blue.b() > blue.r() && blue.b() > blue.g(),
            "上行是浅蓝：{blue:?}"
        );
        assert!(
            green.g() > green.r() && green.g() > green.b(),
            "下行是浅绿：{green:?}"
        );
        let lum = |c: Color32| c.r() as u32 + c.g() as u32 + c.b() as u32;
        assert!(
            lum(blue) > lum(LAMP_OFF) * 2,
            "亮起要明显更亮：{blue:?} vs {LAMP_OFF:?}"
        );

        // 中间档要在「熄灭」与「亮起」之间单调过渡，不能跳
        let mid = lamp_color(theme::ACCENT, 0.5);
        assert!(mid.r() > LAMP_OFF.r() && mid.r() < blue.r(), "{mid:?}");
    }

    /// 灯跟着 terminal 窗体里的记录走：那个方向真有字节才闪；
    /// 页签切走或详情卡关掉（没有窗体）都不该闪。
    #[test]
    fn blink_follows_terminal_rows() {
        let mut snap = snapshot(false);
        snap.apps[0].conn_list = vec![Conn {
            proto: "tcp".into(),
            local_port: 51000,
            peer: "20.205.243.168:443".into(),
            state: "ESTAB".into(),
            down_bps: 900.0,
            ..Default::default()
        }];

        let mut s = Sentinel::for_test(snap.clone());
        s.selected = Some("k1".into());
        s.detail_open = true;
        s.update_blink();
        assert!(s.down_blink.is_some(), "有下行数据 → 下行灯要闪");
        assert!(s.up_blink.is_none(), "上行没动 → 不该跟着闪");

        let mut s2 = Sentinel::for_test(snap.clone());
        s2.selected = Some("k1".into());
        s2.detail_open = true;
        s2.conn_tab = ConnTab::Udp; // 那条记录是 tcp，不在当前窗体里
        s2.update_blink();
        assert!(s2.down_blink.is_none(), "窗体里没有这条记录，灯不该闪");

        let mut s3 = Sentinel::for_test(snap);
        s3.selected = Some("k1".into());
        s3.detail_open = false;
        s3.update_blink();
        assert!(
            s3.down_blink.is_none() && s3.up_blink.is_none(),
            "没有窗体就没有记录更新"
        );
    }

    /// 电源符的弧：两端都在上半平面，且真的绕过底部——缺口朝上，竖线才像插进开关。
    #[test]
    fn power_arc_leaves_the_gap_on_top() {
        let pts = arc_points(pos2(0.0, 0.0), 6.0, -60.0, 240.0, 24);
        assert_eq!(pts.len(), 25);
        let first = pts.first().unwrap();
        let last = pts.last().unwrap();
        assert!(first.y < -4.0 && first.x > 2.0, "起点在右上：{first:?}");
        assert!(last.y < -4.0 && last.x < -2.0, "终点在左上：{last:?}");
        assert!(
            pts.iter().any(|p| p.y > 5.0),
            "弧必须绕过下半圈，否则缺口跑到下面去了"
        );
        // 每个点都要落在圆上（6px 半径）
        for p in &pts {
            assert!((p.x * p.x + p.y * p.y - 36.0).abs() < 0.6, "{p:?} 不在圆上");
        }
    }

    /// 顶栏包数短格式
    #[test]
    fn compact_num_formats() {
        assert_eq!(compact_num(0), "0");
        assert_eq!(compact_num(999), "999");
        assert_eq!(compact_num(1234), "1.2k");
        assert_eq!(compact_num(1_500_000), "1.5M");
    }

    /// 端口多了要折叠，否则详情卡那一行被逗号撑爆。
    #[test]
    fn ports_detail_folds_long_lists() {
        assert_eq!(ports_detail(&[]), "—");
        assert_eq!(ports_detail(&[80]), "80");
        assert_eq!(ports_detail(&[1, 2, 3, 4]), "1, 2, 3, 4");
        assert_eq!(ports_detail(&[1, 2, 3, 4, 5]), "1, 2, 3, 4 等 5 个");
    }

    /// 行尾速率：短格式不超 6 列，0 显示成 `-`。
    #[test]
    fn rate_short_format() {
        assert_eq!(rate_short(0.0), "-");
        assert_eq!(rate_short(512.0), "512B");
        assert_eq!(rate_short(1_500.0), "2K");
        assert_eq!(rate_short(1_500_000.0), "1.5M");
        for v in [999.0, 999_999.0, 999_900_000.0] {
            assert!(rate_short(v).chars().count() <= 6, "{} 太长", rate_short(v));
        }
    }

    /// 点表头切换排序：名字升序 / 带宽降序，两种排法结果必须不同。
    #[test]
    fn sorting_by_name_and_rate_differ() {
        use crate::model::AppNet;
        // 名字靠前的那个反而慢，这样两种排法一定不同
        let a = AppNet {
            name: "curl".into(),
            down_bps: 900.0,
            ..Default::default()
        };
        let b = AppNet {
            name: "Apache".into(),
            down_bps: 10.0,
            ..Default::default()
        };

        let mut by_name = vec![&a, &b];
        sort_apps(&mut by_name, SortBy::Name, &HashMap::new());
        assert_eq!(by_name[0].name, "Apache", "按名字排应大小写不敏感地升序");

        let mut by_rate = vec![&a, &b];
        sort_apps(&mut by_rate, SortBy::Rate, &HashMap::new());
        assert_eq!(by_rate[0].name, "curl", "按带宽排应降序");

        // Flow 不动采集端给的顺序
        let mut by_flow = vec![&a, &b];
        sort_apps(&mut by_flow, SortBy::Flow, &HashMap::new());
        assert_eq!(by_flow[0].name, "curl");
    }

    /// 列宽按「字宽」算：中文按字号宽（约 2 倍拉丁宽），截断用 ASCII `..`。
    /// 回归：旧实现按 size×0.62 数*字符*，154px 的列会放过 20 个中文字
    /// （实际画出来 240px），直接压到「厂商」列上。
    #[test]
    fn text_fits_the_column_for_cjk_and_ascii() {
        let w = C_NAME - 14.0; // 应用名列可用宽 154px
        let size = 12.0;
        let width = |s: &str| s.chars().map(|c| char_w(c, size)).sum::<f32>();

        assert_eq!(fit_text("curl", w, size), "curl", "放得下就原样返回");

        // 长中文名必须被截到列内，且以 ASCII 收尾
        let shown = fit_text("微信开发者工具后台常驻进程", w, size);
        assert!(
            width(&shown) <= w,
            "{shown:?} 占 {}px，列只有 {w}px",
            width(&shown)
        );
        assert!(shown.ends_with(".."), "必须用 ASCII 的 .. 收尾：{shown:?}");
        assert!(!shown.is_ascii(), "不该把中文整段吞掉：{shown:?}");
        assert!(shown.starts_with("微信"), "开头要留得下：{shown:?}");

        // 纯 ASCII 长串同样受约束
        let shown = fit_text("very-long-binary-name-for-a-daemon", w, size);
        assert!(width(&shown) <= w && shown.ends_with(".."), "{shown:?}");

        // 中英混排
        let shown = fit_text("腾讯会议 wemeetapp 后台常驻", w, size);
        assert!(width(&shown) <= w, "{shown:?} 占 {}px", width(&shown));
    }

    /// 带宽排序必须用点表头那一刻的值：数字照样实时变，行序不能变。
    /// 回归：旧实现按实时 bps 排，每秒重排，点击会落到已经移位的行上。
    #[test]
    fn rate_sort_order_is_frozen_at_click_time() {
        let mk = |key: &str, down: f64| AppNet {
            key: key.into(),
            name: key.into(),
            down_bps: down,
            ..Default::default()
        };
        // 点表头那一刻：a 最快，被冻下来
        let mut frozen = HashMap::new();
        frozen.insert("a".to_string(), 900.0);
        frozen.insert("b".to_string(), 10.0);

        // 下一帧速率反过来了
        let a = mk("a", 5.0);
        let b = mk("b", 9000.0);

        let mut list = vec![&a, &b];
        sort_apps(&mut list, SortBy::Rate, &frozen);
        assert_eq!(list[0].key, "a", "冻结后行序不该跟着实时速率翻转");

        // 没有冻结表（还没点过表头）时才按实时值排
        let mut live = vec![&a, &b];
        sort_apps(&mut live, SortBy::Rate, &HashMap::new());
        assert_eq!(live[0].key, "b");
    }

    /// 键盘 ↓ 走表格实际显示的顺序，不是采集端给的顺序。
    /// 回归：改名序后 zebra 是最后一行，↓ 却按采集端顺序跳到了 alpha。
    #[test]
    fn keyboard_navigation_follows_visible_order() {
        let mk = |key: &str, name: &str| AppNet {
            key: key.into(),
            name: name.into(),
            vendor: "x".into(),
            user: "skynet".into(),
            mine: true,
            conns: 1,
            ..Default::default()
        };
        // 采集端顺序（Flow）：zebra, alpha, mike
        let snap = Snapshot {
            ts: 1,
            privileged: false,
            apps: vec![mk("k1", "zebra"), mk("k2", "alpha"), mk("k3", "mike")],
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let mut s = Sentinel::for_test(snap);
        s.sort_by = SortBy::Name; // 视觉顺序：alpha(k2), mike(k3), zebra(k1)
        s.selected = Some("k1".into());
        s.user_picked = true;
        frame(&ctx, &mut s, vec![]);

        let ev = egui::Event::Key {
            key: egui::Key::ArrowDown,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut s, vec![ev]);
        assert_eq!(
            s.selected.as_deref(),
            Some("k1"),
            "zebra 已是可见的最后一行，↓ 不该跳到采集端的下一行"
        );
    }

    /// 回归：选中的行被搜索筛掉后按回车，不能去拦那个看不见的应用。
    #[test]
    fn enter_does_not_act_on_filtered_out_row() {
        let ctx = egui::Context::default();
        let mut s = Sentinel::for_test(snapshot(false));
        frame(&ctx, &mut s, vec![]);
        // 选中 k1（curl），然后把搜索词设成只匹配 sshd
        s.selected = Some("k1".into());
        s.user_picked = true;
        s.query = "sshd".into();
        let ev = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut s, vec![ev]);
        let (msg, _) = s.notice.clone().expect("应给出「已被筛掉」的提示");
        assert!(msg.contains("筛掉"), "提示内容不对：{msg}");
    }

    /// 筛选：关键词打名字/厂商/用户三处，两个开关各管一档。
    #[test]
    fn filter_matches_name_vendor_and_user() {
        use crate::model::AppNet;
        let mut a = AppNet {
            name: "WeChat".into(),
            vendor: "腾讯".into(),
            user: "skynet".into(),
            mine: true,
            ..Default::default()
        };
        assert!(matches_filter(&a, "", false, false));
        assert!(
            matches_filter(&a, "wechat", false, false),
            "名字应大小写不敏感"
        );
        assert!(matches_filter(&a, "腾讯", false, false), "厂商也要能搜");
        assert!(matches_filter(&a, "skynet", false, false), "用户也要能搜");
        assert!(!matches_filter(&a, "飞书", false, false));

        // 没有流量时被「有流量」筛掉
        assert!(!matches_filter(&a, "", true, false));
        a.down_bps = 100.0;
        assert!(matches_filter(&a, "", true, false));

        // 自己的进程被「只看他人」筛掉
        assert!(!matches_filter(&a, "", false, true));
        a.mine = false;
        assert!(matches_filter(&a, "", false, true));
    }

    /// 排序方向：点 ↑ 按上行排、点 ↓ 按下行排，两条连接的结果必须不一样。
    #[test]
    fn conn_sort_direction_changes_order() {
        let mk = |port: u16, up: f64, down: f64| Conn {
            proto: "tcp".into(),
            local_port: port,
            peer: "1.2.3.4:443".into(),
            state: "ESTAB".into(),
            up_bps: up,
            down_bps: down,
            ..Default::default()
        };
        // a 上传猛、下载少；b 反过来
        let a = mk(1000, 900.0, 10.0);
        let b = mk(2000, 10.0, 900.0);

        let mut v = [a.clone(), b.clone()];
        v.sort_by(|x, y| y.up_bps.total_cmp(&x.up_bps));
        assert_eq!(v[0].local_port, 1000, "按上行排时上传猛的在前");

        let mut v2 = [a, b];
        v2.sort_by(|x, y| y.down_bps.total_cmp(&x.down_bps));
        assert_eq!(v2[0].local_port, 2000, "按下行排时下载猛的在前");

        assert_eq!(ConnSort::default(), ConnSort::Down, "默认按下行排");
    }

    /// 连接区默认看 tcp；合并成一个按钮之后，点一下换一边。
    #[test]
    fn conn_tab_defaults_to_tcp_and_toggles() {
        assert_eq!(ConnTab::default(), ConnTab::Tcp);
        assert_eq!(next_tab(ConnTab::Tcp), ConnTab::Udp);
        assert_eq!(next_tab(ConnTab::Udp), ConnTab::Tcp);
        assert_eq!(
            next_tab(next_tab(ConnTab::Tcp)),
            ConnTab::Tcp,
            "两下要回到原处"
        );
    }

    /// 总览波形取的是全机合计，不是某一个应用。
    #[test]
    fn total_wave_sums_every_app() {
        let snap = snapshot(false); // k1: up 100 / down 200, k2: 全 0
        let mut s = Sentinel::for_test(snap.clone());
        s.push_waves(&snap);
        assert_eq!(s.total.up.last(), Some(&100.0));
        assert_eq!(s.total.down.last(), Some(&200.0));
        // 单个应用的波形也要各存一份
        assert!(s.waves.contains_key("k1"));
        assert!(s.waves.contains_key("k2"));
    }

    /// 读数块只占右端一窄条，不能把波形挤没。
    #[test]
    fn rate_block_leaves_room_for_the_chart() {
        let narrow = 980.0 - 300.0 - 20.0; // 最小窗口 − 详情面板 − 边距
        assert!(
            RATE_BLOCK_W + 120.0 < narrow,
            "读数块 {RATE_BLOCK_W}px 挤掉太多波形（可用 {narrow}px）"
        );
    }

    /// 单位有 B/s、KB/s、MB/s 三种宽度，都必须在固定列里放得下。
    #[test]
    fn every_unit_fits_the_fixed_column() {
        for u in ["B/s", "KB/s", "MB/s", "GB/s"] {
            let w = u.chars().count() as f32 * 6.3; // 10.5px 等宽约 6.3px/字符
            assert!(
                w <= SLOT_UNIT - 2.0,
                "单位 {u} 宽 {w}px，固定列只有 {SLOT_UNIT}px"
            );
        }
    }

    /// 最长的一行（标签 + 数字 + 单位）必须塞进块宽，否则会压到波形上。
    #[test]
    fn longest_rate_line_fits_the_block() {
        let label = 21.0; // 「↑ ₚ」按两字宽保守估
        let number = 6.0 * 6.3; // "999.99" 六位，10.5px 等宽约 6.3px/字符
        let need = label + number + SLOT_UNIT;
        assert!(
            need <= RATE_BLOCK_W,
            "最长一行要 {need}px，块宽只有 {RATE_BLOCK_W}px"
        );
        let (v, u) = human_rate(999_990_000.0);
        assert_eq!((v.as_str(), u), ("999.99", "MB/s"));
    }

    /// 多端口只显示第一个 + 计数，不能出现「5672 25…」这种看起来像端口 25 的东西。
    #[test]
    fn ports_text_folds_the_rest() {
        use crate::model::AppNet;
        let mut a = AppNet::default();
        assert_eq!(ports_text(&a), "—");
        a.listen_ports = vec![5672];
        assert_eq!(ports_text(&a), "5672");
        a.listen_ports = vec![5672, 25672, 1883];
        assert_eq!(ports_text(&a), "5672 +2");
    }

    /// 波形窗口只留 60 点，推满之后不会无限长。
    #[test]
    fn wave_window_is_capped() {
        let mut w = Wave::default();
        for i in 0..(WAVE_LEN + 25) {
            push_point(&mut w, i as f64, 0.0);
        }
        assert_eq!(w.up.len(), WAVE_LEN);
        assert_eq!(w.down.len(), WAVE_LEN);
        // 留下的是最新的点
        assert_eq!(w.up.last(), Some(&((WAVE_LEN + 24) as f64)));
    }

    /// UDP 的对端是 0.0.0.0:* 这种未连接形态，端口和状态都要正常成形。
    #[test]
    fn udp_conn_parts_render() {
        let c = Conn {
            proto: "udp".into(),
            local_port: 5353,
            peer: "0.0.0.0:*".into(),
            state: "UNCONN".into(),
            ..Default::default()
        };
        let (port, peer, state) = conn_parts(&c);
        assert_eq!(port, "5353");
        assert_eq!(peer, "0.0.0.0:*");
        assert_eq!(state, "UNC");
    }

    /// 回车与点按钮走同一条路：选中项按回车也要给同样的反馈。
    #[test]
    fn enter_key_triggers_same_path_as_click() {
        let ctx = egui::Context::default();
        let mut s = Sentinel::for_test(snapshot(false));
        frame(&ctx, &mut s, vec![]);
        s.selected = Some("k1".into());
        let ev = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut s, vec![ev]);
        let (msg, _) = s.notice.clone().expect("回车也该有提示");
        assert!(msg.contains("授权"), "提示内容不对：{msg}");
    }
}
