//! Windows 服务：把「采集 + 拦截」后端跑成 SYSTEM 权限的常驻服务。
//!
//! 权限边界（M3 的核心约束）：
//! - GUI（`fwmon`）低权限运行，不直接碰防火墙；
//! - 服务（`fwservice`，注册为 `LocalSystem`）高权限，承载 `platform::backend()`；
//! - GUI 通过命名管道 `\\.\pipe\skynet-firewall` 连到服务，协议与 Linux 端
//!   `fwmon ↔ fwhelper` 的 stdin/stdout NDJSON 一致（每秒一帧快照出、一行命令进）。
//!
//! 本模块同时提供安装 / 卸载 / 升级 / 启停 / 查询，以及 UAC 提权 helper
//! （`ensure_admin_and_rerun`）：普通用户跑 `fwservice install` 会弹 UAC 重新以
//! 管理员身份执行一次，权限只在那一小段操作里升高，服务本体与 GUI 的边界不变。
//!
//! M2 的 WFP 阻断由架构工程师在另一分支实现，这里通过 `platform::windows::BlockEngine`
//! 留接口，卸载时调 `remove_all_filters` 清理（当前是空实现）。

use crate::model::{now_unix, Cmd};
use crate::platform::Backend;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerW, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};
use windows::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// 服务名（SCM 里注册的名字，也是 `sc query` 能看到的名字）。
pub const SERVICE_NAME: &str = "skynet-firewall";
pub const DISPLAY_NAME: &str = "天网哨兵 Skynet Firewall";
/// GUI 与服务之间的命名管道。
pub const PIPE_NAME: &str = r"\\.\pipe\skynet-firewall";

/// 停止请求：控制处理器置位，服务主循环看到就收尾。
static STOP_FLAG: AtomicBool = AtomicBool::new(false);
/// 控制处理器持有的服务状态句柄，主循环报告状态用。
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// 权限
// ---------------------------------------------------------------------------

/// 当前进程是否以管理员令牌运行。服务（LocalSystem）恒为 true，低权限 GUI 为 false。
pub fn is_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// UAC 提权 helper：不是管理员时用 `ShellExecuteW("runas")` 重新拉起自己。
/// 返回 true 表示已拉起（调用方应直接退出）；已是管理员返回 false（照常执行）。
pub fn ensure_admin_and_rerun(args: &[String]) -> bool {
    if is_admin() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe = HSTRING::from(exe.to_string_lossy().as_ref());
    let verb = HSTRING::from("runas");
    // 参数都是简单 token（install/uninstall/start/stop/query），直接拼空格即可。
    let params = HSTRING::from(args.join(" "));
    let ret = unsafe { ShellExecuteW(None, &verb, &exe, &params, None, SW_SHOWNORMAL) };
    // HINSTANCE 以指针形式编码：> 32 表示成功（≤32 是错误码）。
    ret.0 as isize > 32
}

// ---------------------------------------------------------------------------
// 安装 / 卸载 / 启停 / 查询
// ---------------------------------------------------------------------------

/// 安装：注册服务为 LocalSystem、自动启动，指向当前 exe 的 `run` 子命令。
/// 只注册服务条目，不动 %ProgramData% 里的配置，也不动 WFP 过滤器。
pub fn install() -> Result<(), String> {
    create_service()
}

/// 升级：停旧服务 → 换二进制重新注册 → 拉起。
/// 全程不碰 %ProgramData% 的 rules.json、不碰 WFP 过滤器，所以升级不丢配置、不丢拦截。
pub fn upgrade() -> Result<(), String> {
    let _ = delete_service(); // 服务不存在也继续
    create_service()?;
    start()?;
    Ok(())
}

/// 卸载：停服务、删服务条目，再清 WFP 过滤器。
/// 目标：卸载后无残留服务、无残留过滤器。%ProgramData% 的配置保留（重装不丢规则）。
pub fn uninstall() -> Result<(), String> {
    delete_service()?;
    remove_all_filters()
}

/// 注册服务条目（指向当前 exe 的 `run`）。
fn create_service() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // 路径可能带空格（Program Files），必须加引号。
    let binary = format!("\"{}\" run", exe.display());

    let name = HSTRING::from(SERVICE_NAME);
    let display = HSTRING::from(DISPLAY_NAME);
    let bin = HSTRING::from(&binary);

    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CREATE_SERVICE)
            .map_err(|e| format!("打不开服务控制管理器（需要管理员权限）：{e}"))?;
        let _ = CreateServiceW(
            scm,
            &name,
            &display,
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            &bin,
            None,
            None,
            None,
            None,
            None,
        )
        .map_err(|e| format!("创建服务失败：{e}"))?;
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

/// 停服务（如果还在跑）并删服务条目。服务不存在时按已删除处理，不报错。
fn delete_service() -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("打不开服务控制管理器（需要管理员权限）：{e}"))?;
        let name = HSTRING::from(SERVICE_NAME);
        let svc = match OpenServiceW(scm, &name, SERVICE_ALL_ACCESS) {
            Ok(s) => s,
            Err(_) => {
                let _ = CloseServiceHandle(scm);
                return Ok(()); // 本来就不在
            }
        };

        // 还在跑就先停下，等它真正进入 STOPPED。
        if let Ok(Some(s)) = query_service(&svc) {
            if s == ServiceState::Running
                || s == ServiceState::StartPending
                || s == ServiceState::StopPending
            {
                let mut status = SERVICE_STATUS::default();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..30 {
                    std::thread::sleep(Duration::from_millis(200));
                    match query_service(&svc) {
                        Ok(Some(ServiceState::Stopped)) => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            }
        }

        DeleteService(svc).map_err(|e| format!("删除服务失败：{e}"))?;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn start() -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("打不开服务控制管理器：{e}"))?;
        let name = HSTRING::from(SERVICE_NAME);
        let svc =
            OpenServiceW(scm, &name, SERVICE_ALL_ACCESS).map_err(|e| format!("打不开服务：{e}"))?;
        StartServiceW(svc, None).map_err(|e| format!("启动服务失败：{e}"))?;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn stop() -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("打不开服务控制管理器：{e}"))?;
        let name = HSTRING::from(SERVICE_NAME);
        let svc =
            OpenServiceW(scm, &name, SERVICE_ALL_ACCESS).map_err(|e| format!("打不开服务：{e}"))?;
        let mut status = SERVICE_STATUS::default();
        ControlService(svc, SERVICE_CONTROL_STOP, &mut status)
            .map_err(|e| format!("停止服务失败：{e}"))?;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    Paused,
    Unknown(u32),
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            ServiceState::Stopped => "stopped",
            ServiceState::StartPending => "start-pending",
            ServiceState::StopPending => "stop-pending",
            ServiceState::Running => "running",
            ServiceState::Paused => "paused",
            ServiceState::Unknown(_) => "unknown",
        }
    }
}

/// 查询服务状态。服务不存在返回 None。
pub fn query() -> Result<Option<ServiceState>, String> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("打不开服务控制管理器：{e}"))?;
        let name = HSTRING::from(SERVICE_NAME);
        let svc = match OpenServiceW(scm, &name, SERVICE_ALL_ACCESS) {
            Ok(s) => s,
            Err(_) => {
                let _ = CloseServiceHandle(scm);
                return Ok(None);
            }
        };
        let state = query_service(&svc);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        state
    }
}

fn query_service(svc: &SC_HANDLE) -> Result<Option<ServiceState>, String> {
    unsafe {
        let mut buf = vec![0u8; size_of::<SERVICE_STATUS_PROCESS>()];
        let mut needed = 0u32;
        if QueryServiceStatusEx(*svc, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed).is_err()
        {
            return Ok(None);
        }
        let status: SERVICE_STATUS_PROCESS = std::ptr::read(buf.as_ptr() as *const _);
        Ok(Some(match status.dwCurrentState {
            s if s == SERVICE_STOPPED => ServiceState::Stopped,
            s if s == SERVICE_START_PENDING => ServiceState::StartPending,
            s if s == SERVICE_STOP_PENDING => ServiceState::StopPending,
            s if s == SERVICE_RUNNING => ServiceState::Running,
            s => ServiceState::Unknown(s.0),
        }))
    }
}

/// 清理 WFP 过滤器（卸载/升级收尾用）。M3 是空实现——真正的 WFP 清理由 M2 落地。
///
/// 接口先留在这里：M2 实现后，这里调 `platform::windows::BlockEngine::release_all` 的
/// 真实现即可，卸载路径本身不用改。
pub fn remove_all_filters() -> Result<(), String> {
    // TODO(M2): 调 WFP 引擎清掉所有 skynet-firewall 建的过滤器。
    // 当前没有建过过滤器，所以「清干净」就是成功。
    Ok(())
}

// ---------------------------------------------------------------------------
// 服务本体
// ---------------------------------------------------------------------------

/// SCM 拉起服务时的入口（`fwservice run`）。阻塞到服务停止。
pub fn run_dispatcher() -> Result<(), String> {
    let name = HSTRING::from(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_ptr() as *mut _),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr()).map_err(|e| format!("启动服务分发器失败：{e}"))
    }
}

/// 前台调试模式（`fwservice console`）：不经 SCM，直接跑服务主循环。
pub fn run_console() -> Result<(), String> {
    STOP_FLAG.store(false, Ordering::SeqCst);
    service_main_loop();
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name = HSTRING::from(SERVICE_NAME);
    let handle = unsafe { RegisterServiceCtrlHandlerW(&name, Some(handler)) };
    if let Ok(h) = handle {
        STATUS_HANDLE.store(h.0 as usize, Ordering::SeqCst);
    }
    set_status(SERVICE_START_PENDING, 0);
    set_status(SERVICE_RUNNING, 0);
    STOP_FLAG.store(false, Ordering::SeqCst);

    service_main_loop();

    set_status(SERVICE_STOPPED, 0);
}

unsafe extern "system" fn handler(control: u32) {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 1);
            STOP_FLAG.store(true, Ordering::SeqCst);
        }
        _ => {}
    }
}

fn set_status(
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    checkpoint: u32,
) {
    let raw = STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
    if handle.is_invalid() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: 3000,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

/// 服务主循环：接受客户端连接、逐连接服务，直到收到停止请求。
fn service_main_loop() {
    loop {
        if STOP_FLAG.load(Ordering::SeqCst) {
            break;
        }
        let Some(pipe) = accept_client() else {
            break; // 停止请求
        };
        serve_client(pipe);
    }
}

/// 阻塞接受一个客户端，期间允许停止请求打断。返回 None 表示要退出。
fn accept_client() -> Option<HANDLE> {
    loop {
        if STOP_FLAG.load(Ordering::SeqCst) {
            return None;
        }
        let pipe = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(PIPE_NAME),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0),
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                None,
            )
        };
        if pipe.is_invalid() {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }

        let evt = unsafe { CreateEventW(None, true, false, None) }.unwrap_or_default();
        let mut ov = OVERLAPPED {
            hEvent: evt,
            ..Default::default()
        };

        // 重叠 connect：让等待期间还能响应停止请求。
        let connect_result = unsafe { ConnectNamedPipe(pipe, Some(&mut ov)) };
        let _ = connect_result; // ERROR_IO_PENDING / ERROR_PIPE_CONNECTED 都靠事件等待

        loop {
            if STOP_FLAG.load(Ordering::SeqCst) {
                unsafe {
                    let _ = CancelIoEx(pipe, Some(&ov));
                    let _ = DisconnectNamedPipe(pipe);
                    let _ = CloseHandle(pipe);
                    let _ = CloseHandle(evt);
                }
                return None;
            }
            let r = unsafe { WaitForSingleObject(evt, 200) };
            if r == WAIT_OBJECT_0 {
                break; // 客户端已连上
            }
        }
        unsafe {
            let _ = CloseHandle(evt);
        }
        return Some(pipe);
    }
}

/// 服务一个客户端：镜像 Linux `fwhelper` 的 NDJSON 协议。
fn serve_client(pipe: HANDLE) {
    let mut be = crate::platform::backend();
    let mut pending: Vec<u8> = Vec::new();

    loop {
        if STOP_FLAG.load(Ordering::SeqCst) {
            break;
        }

        // 1) 读走客户端发来的所有完整命令。
        let mut cmds: Vec<Cmd> = Vec::new();
        loop {
            let mut avail = 0u32;
            if unsafe { PeekNamedPipe(pipe, None, 0, None, Some(&mut avail), None) }.is_err() {
                let _ = be.release();
                let _ = unsafe { DisconnectNamedPipe(pipe) };
                let _ = unsafe { CloseHandle(pipe) };
                return;
            }
            if avail == 0 {
                break;
            }
            let mut buf = vec![0u8; avail as usize];
            let mut read = 0u32;
            if unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read), None) }.is_err() {
                break;
            }
            pending.extend_from_slice(&buf[..read as usize]);
            while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line[..line.len().saturating_sub(1)])
                    .trim()
                    .to_string();
                if !text.is_empty() {
                    if let Ok(cmd) = serde_json::from_str::<Cmd>(&text) {
                        cmds.push(cmd);
                    }
                }
            }
        }

        // 2) 应用命令，结果作为 notice 回给界面。
        let mut snap = be.snapshot(0);
        snap.ts = now_unix();
        for cmd in cmds {
            let (notice, quit) = apply_cmd(&mut be, cmd);
            snap.notice = Some(notice);
            if quit {
                let _ = be.release();
                let _ = unsafe { DisconnectNamedPipe(pipe) };
                let _ = unsafe { CloseHandle(pipe) };
                return;
            }
        }

        // 3) 写一帧快照。
        let mut line = serde_json::to_string(&snap)
            .unwrap_or_default()
            .into_bytes();
        line.push(b'\n');
        if !write_all(pipe, &line) {
            let _ = be.release();
            let _ = unsafe { DisconnectNamedPipe(pipe) };
            let _ = unsafe { CloseHandle(pipe) };
            return;
        }

        std::thread::sleep(Duration::from_secs(1));
    }

    let _ = be.release();
    let _ = unsafe { DisconnectNamedPipe(pipe) };
    let _ = unsafe { CloseHandle(pipe) };
}

/// 把一条命令交给后端，返回（要给界面的提示, 是否退出）。
/// 与 Linux `fwhelper` 的命令口径一致，单独抽出来是为了能直接单测。
pub(crate) fn apply_cmd(be: &mut impl Backend, cmd: Cmd) -> (String, bool) {
    match cmd {
        Cmd::Block { key } => match be.block(&key, &[], &[]) {
            Ok(()) => (format!("已阻断：{key}"), false),
            Err(e) => (format!("阻断失败：{e}"), false),
        },
        Cmd::Unblock { key } => match be.unblock(&key) {
            Ok(()) => ("已解除阻断".to_string(), false),
            Err(e) => (format!("解除失败：{e}"), false),
        },
        Cmd::Kill { .. } => ("关闭进程暂未实现（需 M1 的进程清单）".to_string(), false),
        Cmd::SetLevel { level } => match be.set_security_level(level) {
            Ok(()) => (
                format!("安全级别已切到「{}」·{}", level.label(), level.desc()),
                false,
            ),
            Err(e) => (format!("切换安全级别失败：{e}"), false),
        },
        Cmd::Release => match be.release() {
            Ok(()) => ("已全部放行".to_string(), false),
            Err(e) => (format!("全部放行失败：{e}"), false),
        },
        Cmd::Quit => ("收到退出命令".to_string(), true),
    }
}

fn write_all(pipe: HANDLE, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        let mut written = 0u32;
        let r = unsafe { WriteFile(pipe, Some(buf), Some(&mut written), None) };
        if r.is_err() || written == 0 {
            return false;
        }
        buf = &buf[written as usize..];
    }
    unsafe { FlushFileBuffers(pipe).is_ok() }
}

/// 连到服务的客户端（GUI 用，或测试用）。返回管道句柄。
///
/// 这是「GUI 低权限 ↔ 服务高权限」的客户端一侧入口：GUI 分支（windows-tray-gui）
/// 拿它连服务、按 NDJSON 协议读快照/写命令，与 Linux `fwmon ↔ fwhelper` 对齐。
pub fn connect_client() -> Result<HANDLE, String> {
    unsafe {
        CreateFileW(
            &HSTRING::from(PIPE_NAME),
            (GENERIC_READ | GENERIC_WRITE).0,
            windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
        .map_err(|e| format!("连不上服务管道：{e}"))
    }
}

// ---------------------------------------------------------------------------
// 验收测试（无需管理员权限 / 无副作用的部分）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SecurityLevel;

    /// 命名管道与服务名要稳定：GUI 与服务靠这两个字面量对齐。
    #[test]
    fn service_and_pipe_names_are_stable() {
        assert_eq!(SERVICE_NAME, "skynet-firewall");
        assert_eq!(PIPE_NAME, r"\\.\pipe\skynet-firewall");
    }

    /// 命令路由：Block 在 M3 只记录意图并回「M2 未实现」，不假装拦住了。
    /// 同时规则要落进配置（升级不丢配置的那份）。
    #[test]
    fn block_records_intent_and_reports_m2_missing() {
        let tmp = std::env::temp_dir().join("skynet-firewall-service-test");
        let _ = std::fs::remove_dir_all(&tmp);

        let mut be = crate::platform::windows::WindowsBackend::with_config(
            crate::winconf::Config::load_from(&tmp),
        );
        let key = r"C:\Program Files\WeChat\WeChat.exe#0";
        let (notice, quit) = apply_cmd(&mut be, Cmd::Block { key: key.into() });
        assert!(!quit);
        assert!(notice.contains("M2 未实现"), "要如实报未实现：{notice}");

        // 意图已持久化：重启/升级后这条规则还在。
        let cfg = crate::winconf::Config::load_from(&tmp);
        assert!(cfg.rules().iter().any(|r| r == key), "规则要落盘");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 级别命令要写进配置；Quit 命令要返回退出标志。
    #[test]
    fn set_level_persists_and_quit_signals_exit() {
        let tmp = std::env::temp_dir().join("skynet-firewall-service-lvl");
        let _ = std::fs::remove_dir_all(&tmp);

        let mut be = crate::platform::windows::WindowsBackend::with_config(
            crate::winconf::Config::load_from(&tmp),
        );
        let (notice, quit) = apply_cmd(
            &mut be,
            Cmd::SetLevel {
                level: SecurityLevel::High,
            },
        );
        assert!(!quit);
        assert!(
            notice.contains("M2 未实现"),
            "级别落 WFP 是 M2，当前应报未实现：{notice}"
        );
        assert_eq!(
            crate::winconf::Config::load_from(&tmp).level(),
            SecurityLevel::High,
            "意图要落盘"
        );

        let (_, quit) = apply_cmd(&mut be, Cmd::Quit);
        assert!(quit, "Quit 要触发服务端退出");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 服务端 ↔ 客户端命名管道往返：客户端连上后能收到一帧合法快照，
    /// 并能下发一条命令。这是「阻断/隔离」链路里 GUI ↔ 服务 的集成验证。
    #[test]
    fn named_pipe_round_trip() {
        // 起一个服务端线程，先服务完这个客户端再退出。
        let server = std::thread::spawn(|| {
            STOP_FLAG.store(false, Ordering::SeqCst);
            let Some(pipe) = accept_client() else {
                return;
            };
            serve_client(pipe);
        });

        // 等管道创建好。
        std::thread::sleep(Duration::from_millis(300));

        let client = connect_client().expect("客户端应连上服务");
        // 收一帧快照（读到一个换行为止）。
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4 << 20];
        for _ in 0..10 {
            let mut avail = 0u32;
            if unsafe { PeekNamedPipe(client, None, 0, None, Some(&mut avail), None) }.is_ok()
                && avail > 0
            {
                let mut read = 0u32;
                if unsafe { ReadFile(client, Some(&mut buf), Some(&mut read), None) }.is_ok() {
                    got.extend_from_slice(&buf[..read as usize]);
                    if got.contains(&b'\n') {
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let line = String::from_utf8_lossy(&got);
        assert!(line.contains('\n'), "应收到一帧快照：{line}");
        let snap: crate::model::Snapshot =
            serde_json::from_str(line.lines().next().unwrap()).expect("快照应是合法 JSON");
        assert_eq!(snap.security_level, crate::model::SecurityLevel::Medium);

        // 下发一条 Release 命令，服务端应处理（不崩、不掉线）。
        let cmd = serde_json::to_string(&Cmd::Release).unwrap() + "\n";
        assert!(write_all(client, cmd.as_bytes()), "命令应写进管道");

        // 触发服务端停止，避免测试挂起。
        STOP_FLAG.store(true, Ordering::SeqCst);
        let _ = unsafe { DisconnectNamedPipe(client) };
        let _ = unsafe { CloseHandle(client) };
        let _ = server.join();
    }
}
