//! 平台边界。界面与 helper 只依赖 `Backend`，换平台是实现换一个 impl。
//!
//! # 三平台落点（这不是设想，是各自唯一可行的路）
//!
//! | | 观测 | 按应用拦截 |
//! |---|---|---|
//! | Linux（已实现） | `ss -anie` + `/proc/<pid>/fd` 反查 inode | 自建 cgroup + nftables `socket cgroupv2` |
//! | Windows | `GetExtendedTcpTable` / `GetExtendedUdpTable`（含 pid）、`GetPerTcpConnectionEStats` 取字节 | WFP：按 `FwpmFilterAdd` 的 app-id（进程路径）挡住；简易版可用 `netsh advfirewall` 的 `program=` 规则，但只能整程序、不能按用户 |
//! | macOS | `proc_pidinfo` + `sysctl net.inet.tcp.pcblist_n` 取连接与字节，`libproc` 拿进程路径 | 只能走 Network Extension（`NEFilterDataProvider`，需开发者签名 + 系统扩展授权）；`pf` 不支持按进程，按 uid 可以但不合需求 |
//!
//! 结论先说：**Linux 能做成按进程的开关，Windows 能做，macOS 要签名和系统扩展授权，
//! 不是纯代码问题**。所以界面与拦截之间必须隔这一层，别把 Linux 的做法写进界面。

use crate::model::{Conn, SecurityLevel, Snapshot};

pub trait Backend {
    fn snapshot(&mut self, my_uid: u32) -> Snapshot;
    fn is_privileged(&self) -> bool;
    fn block(&mut self, key: &str, pids: &[i32], conns: &[Conn]) -> Result<(), String>;
    fn unblock(&mut self, key: &str) -> Result<(), String>;
    fn release(&mut self) -> Result<(), String>;
    fn set_security_level(&mut self, level: SecurityLevel) -> Result<(), String>;
    fn security_level(&self) -> SecurityLevel;
    /// 内核记的拦截计数（包数, 字节数）
    fn counters(&self) -> (u64, u64);
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::Backend;
    use crate::guard::Guard;
    use crate::model::{Conn, SecurityLevel, Snapshot};
    use crate::sample::Sampler;

    pub struct LinuxBackend {
        sampler: Sampler,
        guard: Guard,
        /// 抓包没起来的原因（域名识别要 CAP_NET_RAW）。第一次快照带给界面，之后不再重复。
        capture_note: Option<String>,
    }

    impl LinuxBackend {
        pub fn new() -> Self {
            let names =
                std::sync::Arc::new(std::sync::Mutex::new(crate::netname::NameCache::default()));
            let mut sampler = Sampler::new();
            // 域名归因靠抓包，只有 root 做得到。失败不影响采集与拦截，只是界面上少一列名字。
            let capture_note = match crate::netname::spawn(names.clone()) {
                Ok(()) => {
                    sampler.attach_names(names);
                    None
                }
                Err(e) => Some(format!("{e}；界面显示 IP，不显示域名")),
            };
            // 连接事件源（bpftrace）：补上每秒扫 ss 看不到的短连接。
            // 起不来就安静降级——界面上的「新建连接」显示 0，其余一切照旧。
            let events_note = match crate::ebpf::ConnEvents::spawn() {
                Some(ev) => {
                    let ev = std::sync::Arc::new(ev);
                    sampler.attach_events(ev.clone());
                    // 起来之后才暴露的错（比如内核不支持这个 tracepoint）也要如实说
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    ev.note()
                }
                None => Some("连接事件源不可用（需要 root 与 bpftrace）；短连接会漏记".to_string()),
            };
            Self {
                sampler,
                guard: Guard::new(),
                capture_note: match (capture_note, events_note) {
                    (Some(a), Some(b)) => Some(format!("{a}；{b}")),
                    (a, b) => a.or(b),
                },
            }
        }
    }

    impl Default for LinuxBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Backend for LinuxBackend {
        fn snapshot(&mut self, my_uid: u32) -> Snapshot {
            // 事件源要是挂了（bpftrace 崩了 / 被 kill），短连接会静默变成 0——
            // 看起来像「这个应用没在连东西」，其实是探针没了。这里重起一次。
            if self.sampler.events_alive() == Some(false) {
                match crate::ebpf::ConnEvents::spawn() {
                    Some(ev) => self.sampler.attach_events(std::sync::Arc::new(ev)),
                    None => {
                        self.sampler.detach_events();
                        self.capture_note =
                            Some("连接事件源已退出且无法重起；短连接不再记录".to_string());
                    }
                }
            }
            let mut snap = self.sampler.snapshot(my_uid);

            // 盘上记着、但当前还没生效的规则：应用一出现就立刻拦住。
            // 这就是「关掉界面/重启机器之后拦截还在」的落地方式。
            for key in self.guard.pending() {
                if let Some(a) = snap.apps.iter().find(|a| a.key == key) {
                    let pids = a.pids.clone();
                    let conns = a.conn_list.clone();
                    let _ = self.guard.block(&key, &pids);
                    self.sampler.set_blocked(&key, true);
                    self.guard.kill_established(&conns);
                    if let Some(x) = snap.apps.iter_mut().find(|a| a.key == key) {
                        x.blocked = true;
                    }
                }
            }

            for key in self.guard.blocked_keys() {
                if let Some(a) = snap.apps.iter().find(|a| a.key == key) {
                    // 进程重启后是新 pid，不在受控 cgroup 里，规则对它不生效。
                    // 每轮把它拉回去，阻断才算「一直成立」。
                    let pids = a.pids.clone();
                    self.guard.enforce(&key, &pids);
                }
                if let Some(a) = snap.apps.iter_mut().find(|a| a.key == key) {
                    a.blocked = true;
                }
            }
            // 有规则但应用当前没在跑：补一条占位行，否则用户看不到这条规则、
            // 也就没地方去解除它（这是持久化最容易留下的死角）。
            for key in self.guard.rule_keys() {
                if snap.apps.iter().any(|a| a.key == key) {
                    continue;
                }
                let (exe, uid) = match key.rsplit_once('#') {
                    Some((e, u)) => (e.to_string(), u.parse::<u32>().unwrap_or(0)),
                    None => (key.clone(), 0),
                };
                let name = exe
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("未知应用")
                    .to_string();
                snap.apps.push(crate::model::AppNet {
                    key: key.clone(),
                    name,
                    exe,
                    vendor: "应用未运行".to_string(),
                    uid,
                    user: format!("uid {uid}"),
                    blocked: true,
                    ..Default::default()
                });
            }

            snap.rule_count = self.guard.rule_count();
            snap.security_level = self.guard.level();
            // 旧字段仍给一版：低 = 关，其余 = 开
            snap.high_risk_guard = self.guard.level() != SecurityLevel::Low;
            let (pkts, bytes) = self.guard.read_counters();
            snap.blocked_pkts = pkts;
            snap.blocked_bytes = bytes;
            // 抓包没起来就如实说一次（只在第一帧），别让用户以为域名识别在跑
            if let Some(n) = self.capture_note.take() {
                snap.notice = Some(n);
            }
            snap
        }

        fn is_privileged(&self) -> bool {
            self.sampler.is_privileged()
        }

        fn block(&mut self, key: &str, pids: &[i32], conns: &[Conn]) -> Result<(), String> {
            // 顺序不能反：先上规则把新连接挡住，再断既有的。反过来的话，
            // 断开的一瞬间应用重连会成功，用户会看到「点了阻断还在传」。
            self.guard.block(key, pids)?;
            self.sampler.set_blocked(key, true);
            self.guard.kill_established(conns);
            Ok(())
        }

        fn unblock(&mut self, key: &str) -> Result<(), String> {
            self.guard.unblock(key)?;
            self.sampler.set_blocked(key, false);
            Ok(())
        }

        fn release(&mut self) -> Result<(), String> {
            self.guard.release()
        }

        fn set_security_level(&mut self, level: SecurityLevel) -> Result<(), String> {
            self.guard.set_level(level)
        }

        fn security_level(&self) -> SecurityLevel {
            self.guard.level()
        }

        fn counters(&self) -> (u64, u64) {
            self.guard.read_counters()
        }
    }
}

#[cfg(target_os = "windows")]
pub mod windows {
    //! Windows 观测后端（M1）：只读连接与字节速率，不做任何拦截。
    //!
    //! - 连接清单来自 `GetExtendedTcpTable` / `GetExtendedUdpTable`，自带 pid；
    //! - pid → 可执行路径走 Toolhelp32 快照 + `QueryFullProcessImageNameW`；
    //! - TCP 字节速率用 `GetPerTcpConnectionEStats`（IPv4 与 IPv6 各一路）两次采样差分；
    //! - M1 不碰 WFP：`block` / `unblock` / `set_security_level` 都明确报“M2 未实现”。

    use super::Backend;
    use crate::model::{AppNet, Conn, SecurityLevel, Snapshot};
    use std::collections::{HashMap, HashSet};
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats,
        SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0,
        TCP_ESTATS_DATA_RW_v0, TcpConnectionEstatsData, MIB_TCP6ROW, MIB_TCP6ROW_OWNER_PID,
        MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE, MIB_UDP6ROW2, MIB_UDP6TABLE2, MIB_UDPROW2,
        MIB_UDPTABLE2, TCP_TABLE_OWNER_PID_ALL,
    };

    // `GetUdpTable2` 才带 dwRemoteAddr/dwRemotePort（含 pid）；windows 0.62 只生成了结构体，
    // 函数体没绑，这里补一个最小 FFI。
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetUdpTable2(udptable: *mut MIB_UDPTABLE2, size: *mut u32, order: bool) -> u32;
        fn GetUdp6Table2(udptable: *mut MIB_UDP6TABLE2, size: *mut u32, order: bool) -> u32;
    }
    use windows::Win32::Networking::WinSock::{IN6_ADDR, IN6_ADDR_0};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    /// 明细留全（阻断时要逐条断既有连接），界面只显示前 30 条。
    const MAX_CONNS_PER_APP: usize = 500;

    /// 一条 TCP 连接在两次采样之间的稳定身份。pid 会复用，所以把四元组也带上。
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct ConnKey {
        pid: u32,
        local: String,
        local_port: u16,
        remote: String,
        remote_port: u16,
    }

    struct ObsConn {
        pid: u32,
        proto: &'static str,
        local_port: u16,
        remote: String,
        remote_port: u16,
        state: String,
        listen: bool,
        sent: u64,
        recv: u64,
        up_bps: f64,
        down_bps: f64,
        delta_up: u64,
        delta_down: u64,
    }

    type EstatsSample = (Instant, HashMap<ConnKey, (u64, u64)>);

    pub struct WindowsBackend {
        /// 上一轮 ESTATS 采样：时间点 + 每条连接的累计字节。
        prev: Option<EstatsSample>,
        /// 应用维度的累计字节（只增不减，对齐 Linux 端 total_up / total_down）。
        totals: HashMap<String, (u64, u64)>,
        /// 已启用 ESTATS collection 的连接：之后每 tick 只读、不再重复 Set。
        estats_enabled: HashSet<ConnKey>,
    }

    impl WindowsBackend {
        pub fn new() -> Self {
            Self {
                prev: None,
                totals: HashMap::new(),
                estats_enabled: HashSet::new(),
            }
        }
    }
    impl Default for WindowsBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    fn ipv4(addr: u32) -> String {
        // MIB 表里 IPv4 地址按网络字节序存进 DWORD，`to_le_bytes` 还原成内存里的 octets。
        Ipv4Addr::from(addr.to_le_bytes()).to_string()
    }

    fn ipv6(addr: [u8; 16]) -> String {
        Ipv6Addr::from(addr).to_string()
    }

    fn port(raw: u32) -> u16 {
        // 端口也是网络字节序，只取低 16 位再按大端解释。
        u16::from_be(raw as u16)
    }

    fn tcp_state(code: u32) -> (&'static str, bool) {
        match code {
            2 => ("LISTEN", true),
            3 => ("SYN-SENT", false),
            4 => ("SYN-RECV", false),
            5 => ("ESTAB", false),
            6 => ("FIN-WAIT-1", false),
            7 => ("FIN-WAIT-2", false),
            8 => ("CLOSE-WAIT", false),
            9 => ("CLOSING", false),
            10 => ("LAST-ACK", false),
            11 => ("TIME-WAIT", false),
            12 => ("DELETE-TCB", false),
            _ => ("CLOSED", false),
        }
    }

    fn wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn peer(addr: &str, port: u16) -> String {
        if port == 0 {
            format!("{addr}:*")
        } else {
            format!("{addr}:{port}")
        }
    }

    fn estats_v4(row: &MIB_TCPROW_OWNER_PID, enable: bool) -> Option<(u64, u64)> {
        let row_lh = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: row.dwState,
            },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        };
        if enable {
            let rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true,
            };
            let rw_buf = unsafe {
                std::slice::from_raw_parts(
                    &rw as *const TCP_ESTATS_DATA_RW_v0 as *const u8,
                    size_of::<TCP_ESTATS_DATA_RW_v0>(),
                )
            };
            let set_ret = unsafe {
                SetPerTcpConnectionEStats(&row_lh, TcpConnectionEstatsData, rw_buf, 0, 0)
            };
            if set_ret != 0 {
                return None;
            }
        }
        let mut data = TCP_ESTATS_DATA_ROD_v0::default();
        let buf = unsafe {
            std::slice::from_raw_parts_mut(
                &mut data as *mut TCP_ESTATS_DATA_ROD_v0 as *mut u8,
                size_of::<TCP_ESTATS_DATA_ROD_v0>(),
            )
        };
        let ret = unsafe {
            GetPerTcpConnectionEStats(
                &row_lh,
                TcpConnectionEstatsData,
                None,
                0,
                None,
                0,
                Some(buf),
                0,
            )
        };
        (ret == 0).then_some((data.DataBytesOut, data.DataBytesIn))
    }
    fn estats_v6(row: &MIB_TCP6ROW_OWNER_PID, enable: bool) -> Option<(u64, u64)> {
        let row6 = MIB_TCP6ROW {
            State: MIB_TCP_STATE(row.dwState as i32),
            LocalAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucLocalAddr,
                },
            },
            dwLocalScopeId: row.dwLocalScopeId,
            dwLocalPort: row.dwLocalPort,
            RemoteAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucRemoteAddr,
                },
            },
            dwRemoteScopeId: row.dwRemoteScopeId,
            dwRemotePort: row.dwRemotePort,
        };
        if enable {
            let rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true,
            };
            let rw_buf = unsafe {
                std::slice::from_raw_parts(
                    &rw as *const TCP_ESTATS_DATA_RW_v0 as *const u8,
                    size_of::<TCP_ESTATS_DATA_RW_v0>(),
                )
            };
            let set_ret =
                unsafe { SetPerTcp6ConnectionEStats(&row6, TcpConnectionEstatsData, rw_buf, 0, 0) };
            if set_ret != 0 {
                return None;
            }
        }
        let mut data = TCP_ESTATS_DATA_ROD_v0::default();
        let buf = unsafe {
            std::slice::from_raw_parts_mut(
                &mut data as *mut TCP_ESTATS_DATA_ROD_v0 as *mut u8,
                size_of::<TCP_ESTATS_DATA_ROD_v0>(),
            )
        };
        let ret = unsafe {
            GetPerTcp6ConnectionEStats(
                &row6,
                TcpConnectionEstatsData,
                None,
                0,
                None,
                0,
                Some(buf),
                0,
            )
        };
        (ret == 0).then_some((data.DataBytesOut, data.DataBytesIn))
    }
    /// 两次采样之间的增量：首帧为 0（与 Linux 口径一致），之后是累计值的差。
    fn sample_delta(current: u64, previous: Option<u64>) -> u64 {
        previous.map(|p| current.saturating_sub(p)).unwrap_or(0)
    }

    /// 已连接 UDP 也返回真实对端；未连接的端口为 0，给 `*` 与 UNCONN。
    fn udp_endpoint_v4(remote_addr: u32, remote_port: u32) -> (String, u16, &'static str) {
        let state = if remote_port == 0 { "UNCONN" } else { "ESTAB" };
        (ipv4(remote_addr), port(remote_port), state)
    }

    fn udp_endpoint_v6(remote_addr: [u8; 16], remote_port: u32) -> (String, u16, &'static str) {
        let state = if remote_port == 0 { "UNCONN" } else { "ESTAB" };
        (ipv6(remote_addr), port(remote_port), state)
    }
    fn tcp_table_v4() -> Vec<MIB_TCPROW_OWNER_PID> {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let mut size = buf.len() as u32;
            let ptr = if buf.is_empty() {
                None
            } else {
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void)
            };
            let ret = unsafe {
                GetExtendedTcpTable(ptr, &mut size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
            };
            if ret == 0 {
                if buf.is_empty() {
                    return Vec::new();
                }
                unsafe {
                    let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                    let n = (*table).dwNumEntries as usize;
                    if n == 0 {
                        return Vec::new();
                    }
                    return std::slice::from_raw_parts((*table).table.as_ptr(), n).to_vec();
                }
            }
            if ret != ERROR_INSUFFICIENT_BUFFER {
                return Vec::new();
            }
            buf.resize(size as usize, 0);
        }
        Vec::new()
    }

    fn tcp_table_v6() -> Vec<MIB_TCP6ROW_OWNER_PID> {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let mut size = buf.len() as u32;
            let ptr = if buf.is_empty() {
                None
            } else {
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void)
            };
            let ret = unsafe {
                GetExtendedTcpTable(ptr, &mut size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
            };
            if ret == 0 {
                if buf.is_empty() {
                    return Vec::new();
                }
                unsafe {
                    let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                    let n = (*table).dwNumEntries as usize;
                    if n == 0 {
                        return Vec::new();
                    }
                    return std::slice::from_raw_parts((*table).table.as_ptr(), n).to_vec();
                }
            }
            if ret != ERROR_INSUFFICIENT_BUFFER {
                return Vec::new();
            }
            buf.resize(size as usize, 0);
        }
        Vec::new()
    }

    fn udp_table_v4() -> Vec<MIB_UDPROW2> {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let mut size = buf.len() as u32;
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr() as *mut MIB_UDPTABLE2
            };
            let ret = unsafe { GetUdpTable2(ptr, &mut size, false) };
            if ret == 0 {
                if buf.is_empty() {
                    return Vec::new();
                }
                unsafe {
                    let table = buf.as_ptr() as *const MIB_UDPTABLE2;
                    let n = (*table).dwNumEntries as usize;
                    if n == 0 {
                        return Vec::new();
                    }
                    return std::slice::from_raw_parts((*table).table.as_ptr(), n).to_vec();
                }
            }
            if ret != ERROR_INSUFFICIENT_BUFFER {
                return Vec::new();
            }
            buf.resize(size as usize, 0);
        }
        Vec::new()
    }

    fn udp_table_v6() -> Vec<MIB_UDP6ROW2> {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let mut size = buf.len() as u32;
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr() as *mut MIB_UDP6TABLE2
            };
            let ret = unsafe { GetUdp6Table2(ptr, &mut size, false) };
            if ret == 0 {
                if buf.is_empty() {
                    return Vec::new();
                }
                unsafe {
                    let table = buf.as_ptr() as *const MIB_UDP6TABLE2;
                    let n = (*table).dwNumEntries as usize;
                    if n == 0 {
                        return Vec::new();
                    }
                    return std::slice::from_raw_parts((*table).table.as_ptr(), n).to_vec();
                }
            }
            if ret != ERROR_INSUFFICIENT_BUFFER {
                return Vec::new();
            }
            buf.resize(size as usize, 0);
        }
        Vec::new()
    }
    fn process_names() -> HashMap<u32, String> {
        let mut out = HashMap::new();
        let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            Ok(h) => h,
            Err(_) => return out,
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = unsafe { Process32FirstW(snap, &mut entry).is_ok() };
        while ok {
            out.insert(entry.th32ProcessID, wide(&entry.szExeFile));
            ok = unsafe { Process32NextW(snap, &mut entry).is_ok() };
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
        out
    }

    fn full_exe(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ret = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        ret.ok()?;
        if len == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    fn display_name(exe: &str) -> String {
        exe.rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("未知应用")
            .to_string()
    }

    fn is_elevated() -> bool {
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

    impl Backend for WindowsBackend {
        fn snapshot(&mut self, _my_uid: u32) -> Snapshot {
            let now = Instant::now();
            let dt = self
                .prev
                .as_ref()
                .map(|(t, _)| now.duration_since(*t).as_secs_f64())
                .unwrap_or(0.0);
            let prev_map = self.prev.as_ref().map(|(_, m)| m);
            let mut new_prev: HashMap<ConnKey, (u64, u64)> = HashMap::new();
            let mut obs: Vec<ObsConn> = Vec::new();

            for row in tcp_table_v4() {
                let local = ipv4(row.dwLocalAddr);
                let remote = ipv4(row.dwRemoteAddr);
                let (state, listen) = tcp_state(row.dwState);
                let key = ConnKey {
                    pid: row.dwOwningPid,
                    local: local.clone(),
                    local_port: port(row.dwLocalPort),
                    remote: remote.clone(),
                    remote_port: port(row.dwRemotePort),
                };
                let enable = !self.estats_enabled.contains(&key);
                let bytes = estats_v4(&row, enable);
                if enable && bytes.is_some() {
                    self.estats_enabled.insert(key.clone());
                }
                let sent = bytes.map(|(s, _)| s).unwrap_or(0);
                let recv = bytes.map(|(_, r)| r).unwrap_or(0);
                let prev_bytes = prev_map.and_then(|m| m.get(&key));
                let (up_bps, down_bps) = match prev_bytes {
                    Some((ps, pr)) if dt > 0.0 => (
                        sent.saturating_sub(*ps) as f64 / dt,
                        recv.saturating_sub(*pr) as f64 / dt,
                    ),
                    _ => (0.0, 0.0),
                };
                let delta_up = sample_delta(sent, prev_bytes.map(|(ps, _)| *ps));
                let delta_down = sample_delta(recv, prev_bytes.map(|(_, pr)| *pr));
                new_prev.insert(key, (sent, recv));
                obs.push(ObsConn {
                    pid: row.dwOwningPid,
                    proto: "tcp",
                    local_port: port(row.dwLocalPort),
                    remote,
                    remote_port: port(row.dwRemotePort),
                    state: state.to_string(),
                    listen,
                    sent,
                    recv,
                    up_bps,
                    down_bps,
                    delta_up,
                    delta_down,
                });
            }

            for row in tcp_table_v6() {
                let local = ipv6(row.ucLocalAddr);
                let remote = ipv6(row.ucRemoteAddr);
                let (state, listen) = tcp_state(row.dwState);
                let key = ConnKey {
                    pid: row.dwOwningPid,
                    local: local.clone(),
                    local_port: port(row.dwLocalPort),
                    remote: remote.clone(),
                    remote_port: port(row.dwRemotePort),
                };
                let enable = !self.estats_enabled.contains(&key);
                let bytes = estats_v6(&row, enable);
                if enable && bytes.is_some() {
                    self.estats_enabled.insert(key.clone());
                }
                let sent = bytes.map(|(s, _)| s).unwrap_or(0);
                let recv = bytes.map(|(_, r)| r).unwrap_or(0);
                let prev_bytes = prev_map.and_then(|m| m.get(&key));
                let (up_bps, down_bps) = match prev_bytes {
                    Some((ps, pr)) if dt > 0.0 => (
                        sent.saturating_sub(*ps) as f64 / dt,
                        recv.saturating_sub(*pr) as f64 / dt,
                    ),
                    _ => (0.0, 0.0),
                };
                let delta_up = sample_delta(sent, prev_bytes.map(|(ps, _)| *ps));
                let delta_down = sample_delta(recv, prev_bytes.map(|(_, pr)| *pr));
                new_prev.insert(key, (sent, recv));
                obs.push(ObsConn {
                    pid: row.dwOwningPid,
                    proto: "tcp",
                    local_port: port(row.dwLocalPort),
                    remote,
                    remote_port: port(row.dwRemotePort),
                    state: state.to_string(),
                    listen,
                    sent,
                    recv,
                    up_bps,
                    down_bps,
                    delta_up,
                    delta_down,
                });
            }
            for row in udp_table_v4() {
                let (remote, remote_port, state) =
                    udp_endpoint_v4(row.dwRemoteAddr, row.dwRemotePort);
                obs.push(ObsConn {
                    pid: row.dwOwningPid,
                    proto: "udp",
                    local_port: port(row.dwLocalPort),
                    remote,
                    remote_port,
                    state: state.to_string(),
                    listen: false,
                    sent: 0,
                    recv: 0,
                    up_bps: 0.0,
                    down_bps: 0.0,
                    delta_up: 0,
                    delta_down: 0,
                });
            }

            for row in udp_table_v6() {
                let (remote, remote_port, state) =
                    udp_endpoint_v6(row.ucRemoteAddr, row.dwRemotePort);
                obs.push(ObsConn {
                    pid: row.dwOwningPid,
                    proto: "udp",
                    local_port: port(row.dwLocalPort),
                    remote,
                    remote_port,
                    state: state.to_string(),
                    listen: false,
                    sent: 0,
                    recv: 0,
                    up_bps: 0.0,
                    down_bps: 0.0,
                    delta_up: 0,
                    delta_down: 0,
                });
            }
            let names = process_names();
            let mut exe_cache: HashMap<u32, String> = HashMap::new();
            let mut apps: HashMap<String, AppNet> = HashMap::new();

            for c in &obs {
                let exe = match exe_cache.get(&c.pid) {
                    Some(e) => e.clone(),
                    None => {
                        let e = full_exe(c.pid).unwrap_or_else(|| {
                            names
                                .get(&c.pid)
                                .cloned()
                                .unwrap_or_else(|| format!("pid {}", c.pid))
                        });
                        exe_cache.insert(c.pid, e.clone());
                        e
                    }
                };
                let key = format!("{exe}#0");
                let totals = self.totals.entry(key.clone()).or_insert((0, 0));
                totals.0 = totals.0.saturating_add(c.delta_up);
                totals.1 = totals.1.saturating_add(c.delta_down);

                let entry = apps.entry(key.clone()).or_insert_with(|| AppNet {
                    key: key.clone(),
                    name: display_name(&exe),
                    exe: exe.clone(),
                    vendor: "未知".to_string(),
                    uid: 0,
                    user: String::new(),
                    mine: true,
                    ..Default::default()
                });
                entry.conns += 1;
                entry.up_bps += c.up_bps;
                entry.down_bps += c.down_bps;
                if c.listen && c.local_port > 0 {
                    entry.listen_ports.push(c.local_port);
                }
                entry.pids.push(c.pid as i32);
                if entry.conn_list.len() < MAX_CONNS_PER_APP {
                    entry.conn_list.push(Conn {
                        proto: c.proto.to_string(),
                        local_port: c.local_port,
                        peer: peer(&c.remote, c.remote_port),
                        state: c.state.clone(),
                        listen: c.listen,
                        up_bps: c.up_bps,
                        down_bps: c.down_bps,
                        sent: c.sent,
                        recv: c.recv,
                        domain: String::new(),
                    });
                }
            }

            let mut apps: Vec<AppNet> = apps.into_values().collect();
            for app in &mut apps {
                if let Some((up, down)) = self.totals.get(&app.key) {
                    app.total_up = *up;
                    app.total_down = *down;
                }
                app.listen_ports.sort_unstable();
                app.listen_ports.dedup();
                app.pids.sort_unstable();
                app.pids.dedup();
            }
            // 排序键只用只增不减的累计流量，避免每秒按瞬时带宽重排、行乱跳。
            apps.sort_by(|a, b| {
                (b.total_up + b.total_down)
                    .cmp(&(a.total_up + a.total_down))
                    .then(a.name.cmp(&b.name))
            });

            self.estats_enabled.retain(|k| new_prev.contains_key(k));
            self.prev = Some((now, new_prev));

            Snapshot {
                ts: crate::model::now_unix(),
                privileged: self.is_privileged(),
                apps,
                error: None,
                notice: None,
                security_level: SecurityLevel::Low,
                high_risk_guard: false,
                ..Default::default()
            }
        }

        fn is_privileged(&self) -> bool {
            is_elevated()
        }

        fn block(&mut self, _key: &str, _pids: &[i32], _conns: &[Conn]) -> Result<(), String> {
            Err("M2 未实现：Windows 阻断走 WFP，尚未实现".into())
        }

        fn unblock(&mut self, _key: &str) -> Result<(), String> {
            Err("M2 未实现：Windows 阻断走 WFP，尚未实现".into())
        }

        fn release(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn set_security_level(&mut self, _level: SecurityLevel) -> Result<(), String> {
            Err("M2 未实现：Windows 阻断走 WFP，尚未实现".into())
        }

        fn security_level(&self) -> SecurityLevel {
            SecurityLevel::Low
        }

        fn counters(&self) -> (u64, u64) {
            (0, 0)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ipv4_decodes_network_byte_order() {
            assert_eq!(ipv4(0x0100_007f), "127.0.0.1");
            assert_eq!(ipv4(0x0000_0000), "0.0.0.0");
        }

        #[test]
        fn ipv6_formats_loopback() {
            let mut addr = [0u8; 16];
            addr[15] = 1;
            assert_eq!(ipv6(addr), "::1");
        }

        #[test]
        fn port_decodes_network_byte_order() {
            assert_eq!(port(0x5000), 80);
            assert_eq!(port(0xbb01), 443);
        }

        #[test]
        fn tcp_state_maps_codes() {
            assert_eq!(tcp_state(2), ("LISTEN", true));
            assert_eq!(tcp_state(5), ("ESTAB", false));
            assert_eq!(tcp_state(0), ("CLOSED", false));
        }

        #[test]
        fn wide_trims_at_nul_and_decodes_utf16() {
            assert_eq!(wide(&[0x4f60, 0x597d, 0]), "你好");
            assert_eq!(wide(&[0u16; 0]), "");
        }

        #[test]
        fn first_frame_delta_is_zero_like_linux() {
            assert_eq!(sample_delta(123, None), 0);
            assert_eq!(sample_delta(123, Some(100)), 23);
            assert_eq!(sample_delta(40, Some(100)), 0);
        }

        #[test]
        fn udp_endpoints_use_real_peer() {
            assert_eq!(
                udp_endpoint_v4(0x0100_007f, 0x5000),
                ("127.0.0.1".to_string(), 80, "ESTAB")
            );
            assert_eq!(udp_endpoint_v4(0, 0), ("0.0.0.0".to_string(), 0, "UNCONN"));
            let mut addr = [0u8; 16];
            addr[15] = 1;
            assert_eq!(
                udp_endpoint_v6(addr, 0x5000),
                ("::1".to_string(), 80, "ESTAB")
            );
            assert_eq!(
                udp_endpoint_v6([0u8; 16], 0),
                ("::".to_string(), 0, "UNCONN")
            );
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub mod unsupported {
    //! 别的平台先占位：界面能起来，但采集为空并明确说明，不假装有数据。
    use super::Backend;
    use crate::model::{Conn, SecurityLevel, Snapshot};

    pub struct UnsupportedBackend;

    impl Backend for UnsupportedBackend {
        fn snapshot(&mut self, _my_uid: u32) -> Snapshot {
            Snapshot {
                ts: crate::model::now_unix(),
                privileged: false,
                apps: Vec::new(),
                error: Some("当前平台还没实现采集后端，见 platform.rs 的三平台落点".into()),
                notice: None,
            }
        }
        fn is_privileged(&self) -> bool {
            false
        }
        fn block(&mut self, _key: &str, _pids: &[i32], _conns: &[Conn]) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn unblock(&mut self, _key: &str) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn release(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn set_security_level(&mut self, _level: SecurityLevel) -> Result<(), String> {
            Err("当前平台还没实现拦截后端".into())
        }
        fn security_level(&self) -> SecurityLevel {
            SecurityLevel::Low
        }
        fn counters(&self) -> (u64, u64) {
            (0, 0)
        }
    }
}

#[cfg(target_os = "linux")]
pub fn backend() -> impl Backend {
    linux::LinuxBackend::new()
}

#[cfg(target_os = "windows")]
pub fn backend() -> impl Backend {
    windows::WindowsBackend::new()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn backend() -> impl Backend {
    unsupported::UnsupportedBackend
}

/// 用系统默认浏览器打开网址。失败不报错、不阻塞界面——打不开浏览器
/// 不是需要打断用户的错误。
pub fn open_url(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

/// 当前进程的 uid。helper 是 root 跑的，所以要靠参数/SESSION 变量知道「谁在看着屏幕」。
#[cfg(target_os = "linux")]
pub fn current_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
pub fn current_uid() -> u32 {
    0
}
