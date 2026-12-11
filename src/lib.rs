//! 天网哨兵 — 联网进程观测与按应用拦截。
//!
//! 分两个二进制：`fwmon`（界面，跑用户身份）与 `fwhelper`（采集 + 拦截，跑 root）。
//! 界面读 helper 的 NDJSON 快照，向它写命令；两边共用本 crate 的类型。
//!
//! 平台分工写在 `platform` 里：Linux 已实现，Windows / macOS 只留接口与落点说明。

#[cfg(target_os = "linux")]
pub mod app;
#[cfg(target_os = "linux")]
pub mod ebpf;
#[cfg(target_os = "linux")]
pub mod guard;
#[cfg(target_os = "linux")]
pub mod ledger;
pub mod mini;
pub mod model;
#[cfg(target_os = "linux")]
pub mod netname;
pub mod platform;
#[cfg(target_os = "linux")]
pub mod sample;
pub mod theme;
#[cfg(target_os = "linux")]
pub mod tray;
pub mod vendor;
