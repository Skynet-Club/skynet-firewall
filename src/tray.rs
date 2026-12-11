//! 托盘图标。
//!
//! Windows 走 tray-icon（底层是 Shell_NotifyIcon），菜单事件由 winit 的消息循环喂进来。
//! Linux 继续走 ksni 的 D-Bus SNI 协议——那套实现已经踩过 Wayland 的坑（叫不回窗口、
//! D-Bus 名字不注销会留运行点），不轻易动它。两边对界面暴露同一个接口：
//! `start` / `shutdown_tray` / `claim_single_instance` / `take_wake`。

use std::sync::mpsc::Receiver;

/// 托盘菜单能触发的事
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCmd {
    /// 把窗口叫回来
    Show,
    /// 真退出（不是收到托盘）
    Quit,
}

/// 托盘句柄。界面把它存在 `Sentinel` 里，而不是放进全局静态：
/// Windows 的 `TrayIcon` 内部是 `Rc`，不是 `Send`，只能留在创建它的主线程
/// （也就是 eframe App 里）；Linux 的命令通道顺手也放进同一个句柄。
pub struct Tray {
    rx: Option<Receiver<TrayCmd>>,
    /// Windows 的图标必须被持有到退出；它只是“拿着”，不会直接读字段。
    #[cfg(target_os = "windows")]
    #[allow(dead_code)]
    icon: Option<tray_icon::TrayIcon>,
}

impl Tray {
    /// 托盘菜单发命令的通道。None = 没有托盘（界面关窗口即退出）。
    pub fn receiver(&self) -> Option<&Receiver<TrayCmd>> {
        self.rx.as_ref()
    }

    /// 测试用：只包一条命令通道，不建真托盘。
    #[cfg(test)]
    pub(crate) fn for_test(rx: Receiver<TrayCmd>) -> Self {
        Self {
            rx: Some(rx),
            #[cfg(target_os = "windows")]
            icon: None,
        }
    }
}

// ============================================================================
// Linux：ksni（D-Bus StatusNotifierItem）
// ============================================================================

#[cfg(target_os = "linux")]
mod linux {
    use super::{Tray, TrayCmd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::channel;

    use ksni::menu::{MenuItem, StandardItem};

    struct SniTray {
        tx: std::sync::mpsc::Sender<TrayCmd>,
        /// 叫醒界面用：菜单点了必须自己 request_repaint，
        /// 否则「有变化才重绘」的界面根本不处理这条命令（表现就是点了没反应）。
        ctx: egui::Context,
    }

    impl SniTray {
        fn fire(&self, cmd: TrayCmd) {
            let _ = self.tx.send(cmd);
            self.ctx.request_repaint();
        }
    }

    impl ksni::Tray for SniTray {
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
    static TRAY_HANDLE: std::sync::Mutex<Option<ksni::blocking::Handle<SniTray>>> =
        std::sync::Mutex::new(None);

    /// 启动托盘。桌面没有 SNI 宿主时返回 None —— 那就老老实实关窗口即退出，
    /// 免得用户关了窗口却找不到入口。
    pub fn start(ctx: egui::Context) -> Option<Tray> {
        let (tx, rx) = channel();
        match ksni::blocking::TrayMethods::spawn(SniTray { tx, ctx }) {
            Ok(handle) => {
                if let Ok(mut g) = TRAY_HANDLE.lock() {
                    *g = Some(handle);
                }
                Some(Tray { rx: Some(rx) })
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
}

#[cfg(target_os = "linux")]
pub use linux::{
    claim_single_instance, install_wake_signal, release_single_instance, shutdown_tray, start,
    take_wake,
};

// ============================================================================
// Windows：tray-icon（Shell_NotifyIcon）
// ============================================================================

#[cfg(target_os = "windows")]
mod windows {
    use super::{Tray, TrayCmd};
    use std::sync::mpsc::channel;
    use std::sync::Mutex;

    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    /// 单实例互斥体。进程存活期间必须一直持有，否则锁一放第二个实例就能起来。
    static MUTEX_HANDLE: Mutex<Option<isize>> = Mutex::new(None);
    /// 唤醒事件：第二个实例 SetEvent，第一个实例在 take_wake 里 Wait(0) 收。
    static WAKE_EVENT: Mutex<Option<isize>> = Mutex::new(None);

    /// UTF-16 + 结尾 NUL，供 Win32 的 `*W` API 用。
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 把内置 PNG 解成 tray-icon 要的 RGBA。64×64 交给 Shell_NotifyIcon 自己缩放。
    fn load_icon() -> Option<Icon> {
        const PNG: &[u8] = include_bytes!("../assets/icon-64.png");
        let mut decoder = png::Decoder::new(PNG);
        decoder.set_transformations(
            png::Transformations::normalize_to_color8() | png::Transformations::ALPHA,
        );
        let mut reader = decoder.read_info().ok()?;
        let mut buf = vec![0; reader.output_buffer_size()];
        reader.next_frame(&mut buf).ok()?;
        let (w, h) = (reader.info().width, reader.info().height);
        Icon::from_rgba(buf, w, h).ok()
    }

    pub fn start(ctx: egui::Context) -> Option<Tray> {
        let (tx, rx) = channel();
        let icon = load_icon()?;

        let menu = Menu::new();
        let show = MenuItem::new("显示窗口", true, None);
        let quit = MenuItem::new("退出", true, None);
        menu.append(&show).ok()?;
        menu.append(&PredefinedMenuItem::separator()).ok()?;
        menu.append(&quit).ok()?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("天网哨兵")
            .with_icon(icon)
            .build();

        match tray {
            Ok(tray_icon) => {
                let show_id = show.id().clone();
                let quit_id = quit.id().clone();

                // 菜单 / 点击事件由 winit 的消息循环推进；这里只做转发，
                // 并且跟 ksni 版一样自己 request_repaint 叫醒界面。
                std::thread::spawn(move || loop {
                    let mut woke = false;
                    while let Ok(event) = MenuEvent::receiver().try_recv() {
                        if event.id() == &show_id {
                            let _ = tx.send(TrayCmd::Show);
                            woke = true;
                        } else if event.id() == &quit_id {
                            let _ = tx.send(TrayCmd::Quit);
                            woke = true;
                        }
                    }
                    while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let _ = tx.send(TrayCmd::Show);
                            woke = true;
                        }
                    }
                    if woke {
                        ctx.request_repaint();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                });

                Some(Tray {
                    rx: Some(rx),
                    icon: Some(tray_icon),
                })
            }
            Err(e) => {
                eprintln!("托盘起不来（{e}），关窗口将直接退出");
                None
            }
        }
    }

    /// Windows 的图标生命周期由 `Tray` 句柄的 drop 管理，这里不需要额外动作。
    pub fn shutdown_tray() {}

    /// Windows 没有 SIGUSR1；唤醒走命名事件，由 `take_wake` 轮询。
    pub fn install_wake_signal() {}

    /// 这一帧有没有收到第二个实例的唤醒。
    pub fn take_wake() -> bool {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let ev = WAKE_EVENT.lock().ok().and_then(|g| *g);
        match ev {
            Some(h) => {
                let signaled = unsafe { WaitForSingleObject(h as _, 0) };
                signaled == WAIT_OBJECT_0
            }
            None => false,
        }
    }

    /// 单实例：命名互斥体探活，已存在就 SetEvent 叫醒旧实例并返回 false。
    pub fn claim_single_instance() -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::{
            CreateEventW, CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE,
        };

        let mutex_name = wide("Local\\skynet-firewall.single-instance");
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        if mutex.is_null() {
            // 建锁失败就放行：宁可起两个实例，也不能让界面起不来。
            return true;
        }

        let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already {
            unsafe { CloseHandle(mutex) };
            let ev_name = wide("Local\\skynet-firewall.wake");
            let ev = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr()) };
            if !ev.is_null() {
                unsafe { SetEvent(ev) };
                unsafe { CloseHandle(ev) };
            }
            return false;
        }

        if let Ok(mut g) = MUTEX_HANDLE.lock() {
            *g = Some(mutex as isize);
        }
        let ev_name = wide("Local\\skynet-firewall.wake");
        let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, ev_name.as_ptr()) };
        if !ev.is_null() {
            if let Ok(mut g) = WAKE_EVENT.lock() {
                *g = Some(ev as isize);
            }
        }
        true
    }

    /// 退出时关掉互斥体与事件句柄（进程退出时 OS 也会兜底回收）。
    pub fn release_single_instance() {
        use windows_sys::Win32::Foundation::CloseHandle;

        if let Ok(mut g) = WAKE_EVENT.lock() {
            if let Some(h) = g.take() {
                unsafe { CloseHandle(h as _) };
            }
        }
        if let Ok(mut g) = MUTEX_HANDLE.lock() {
            if let Some(h) = g.take() {
                unsafe { CloseHandle(h as _) };
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    claim_single_instance, install_wake_signal, release_single_instance, shutdown_tray, start,
    take_wake,
};
