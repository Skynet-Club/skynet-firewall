//! 托盘图标（StatusNotifierItem）。
//!
//! 走 D-Bus 的 SNI 协议，由桌面自己的托盘宿主（这里是 gnome-shell +
//! ubuntu-appindicators 扩展）去画，所以不引 GTK、不碰 eframe 的事件循环。
//!
//! 图标只给**主题名**，不给位图：桌面会按自己的尺寸（22/24/44…）从
//! hicolor 里挑，比我们写死几个 PNG 更稳。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};

use ksni::menu::{MenuItem, StandardItem};

/// 托盘菜单能触发的事
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCmd {
    /// 把窗口叫回来
    Show,
    /// 真退出（不是收到托盘）
    Quit,
}

struct Tray {
    tx: Sender<TrayCmd>,
    /// 叫醒界面用：菜单点了必须自己 request_repaint，
    /// 否则「有变化才重绘」的界面根本不处理这条命令（表现就是点了没反应）。
    ctx: egui::Context,
}

impl Tray {
    fn fire(&self, cmd: TrayCmd) {
        let _ = self.tx.send(cmd);
        self.ctx.request_repaint();
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "skynet-firewall".into()
    }

    fn title(&self) -> String {
        "天网哨兵".into()
    }

    fn icon_name(&self) -> String {
        // 指向 /usr/share/icons/hicolor/*/apps/skynet-firewall.png
        "skynet-firewall".into()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        // 左键点图标 = 叫回窗口（Wayland 下叫不回来，就别发注定没结果的命令）
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            self.fire(TrayCmd::Show);
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        // Wayland 下程序既藏不起窗口也叫不回来（winit 的 set_visible/set_minimized(false)/
        // focus_window 都是空实现），画一个「显示窗口」只会变成第二个「点了没反应」。
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            items.push(
                StandardItem {
                    label: "显示窗口".into(),
                    activate: Box::new(|t: &mut Self| t.fire(TrayCmd::Show)),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            items.push(
                StandardItem {
                    label: "窗口在 dash 里，点图标找回".into(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "退出".into(),
                activate: Box::new(|t: &mut Self| t.fire(TrayCmd::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }
}

/// 托盘句柄。留着只为一件事：**退出时把 SNI 名字从 D-Bus 上注销**。
///
/// 不注销的后果实测过：进程早没了，`org.kde.StatusNotifierItem-<pid>-1` 还挂在
/// `StatusNotifierWatcher` 的列表里，桌面就一直认为这个应用还在跑——Dock 上留着运行点，
/// 点它的时候鼠标转圈等一个永远不会回应的进程。用户看到的就是「点了退出，程序还在」。
static TRAY_HANDLE: std::sync::Mutex<Option<ksni::blocking::Handle<Tray>>> =
    std::sync::Mutex::new(None);

/// 启动托盘，返回接收命令的通道。
/// 桌面没有 SNI 宿主时返回 None —— 那就老老实实关窗口即退出，
/// 免得用户关了窗口却找不到入口。
pub fn start(ctx: egui::Context) -> Option<Receiver<TrayCmd>> {
    let (tx, rx) = channel();
    match ksni::blocking::TrayMethods::spawn(Tray { tx, ctx }) {
        Ok(handle) => {
            if let Ok(mut g) = TRAY_HANDLE.lock() {
                *g = Some(handle);
            }
            Some(rx)
        }
        Err(e) => {
            eprintln!("托盘起不来（{e}），关窗口将直接退出");
            None
        }
    }
}

/// 注销托盘服务（发 `StatusNotifierItemUnregistered` 并断开名字）。
/// 退出路径必须调它；正常退出时它是最后几毫秒里的一个本地 D-Bus 往返。
pub fn shutdown_tray() {
    let handle = TRAY_HANDLE.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = handle {
        let t0 = std::time::Instant::now();
        h.shutdown().wait();
        eprintln!("托盘已注销，用时 {:?}", t0.elapsed());
    }
}

static WAKE: AtomicBool = AtomicBool::new(false);

/// 第二个实例启动时用来唤醒第一个实例的信号
extern "C" fn on_sigusr1(_sig: libc::c_int) {
    WAKE.store(true, Ordering::SeqCst);
}

/// 处理 SIGUSR1：第二个实例通过它让已有窗口现身
pub fn install_wake_signal() {
    unsafe {
        // 先转成裸指针再转 sighandler_t，直接转函数项会被 lint 拒绝
        libc::signal(libc::SIGUSR1, on_sigusr1 as *const () as libc::sighandler_t);
    }
}

/// 这一帧有没有收到唤醒信号
pub fn take_wake() -> bool {
    WAKE.swap(false, Ordering::SeqCst)
}

/// 单实例：已经有别的实例在跑就唤醒它并返回 false。
///
/// 用 pid 文件而不是 D-Bus 名字，是因为这里只需要"叫醒那个进程"，
/// 不需要传数据。`kill(pid, 0)` 顺带把僵尸 pid 和复用 pid 筛掉。
pub fn claim_single_instance() -> bool {
    let uid = unsafe { libc::getuid() };
    let path = format!("/run/user/{uid}/skynet-firewall.pid");

    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(pid) = text.trim().parse::<i32>() {
            if pid > 0 && pid != std::process::id() as i32 {
                // 进程还在（kill 0 只探活，不发信号）
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                if alive {
                    unsafe {
                        libc::kill(pid, libc::SIGUSR1);
                    }
                    return false;
                }
            }
        }
    }

    // 目录可能不存在（非 systemd 用户会话），失败就放弃单实例保护
    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, std::process::id().to_string());
    install_wake_signal();
    true
}

/// 退出前把 pid 文件删掉，别让下一个实例去唤醒一个已经不存在的进程
pub fn release_single_instance() {
    let uid = unsafe { libc::getuid() };
    let _ = std::fs::remove_file(format!("/run/user/{uid}/skynet-firewall.pid"));
}
