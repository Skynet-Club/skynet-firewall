//! 天网哨兵 — 联网进程观测与按应用拦截。
//!
//! Linux 分两个二进制：`fwmon`（界面，跑用户身份）与 `fwhelper`（采集 + 拦截，跑 root）。
//! 界面读 helper 的 NDJSON 快照，向它写命令；两边共用本 crate 的类型。
//!
//! Windows 分三个二进制：`fwmon`（界面，低权限）、`fwservice`（Windows 服务，高权限，
//! 承载采集与拦截后端）与 `fwhelper`（一次性的运维/排障入口）。GUI 通过命名管道
//! 连到服务，协议与 Linux 的 stdin/stdout NDJSON 一致。
//!
//! 平台分工写在 `platform` 里：Linux 已实现；Windows 观测（M1）已接入，WFP 阻断
//! （M2）待实现；服务化、安装/卸载/升级与验收落 `service` / `winconf`。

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
#[cfg(target_os = "windows")]
pub mod service;
pub mod theme;
#[cfg(target_os = "linux")]
pub mod tray;
pub mod vendor;
#[cfg(target_os = "windows")]
pub mod winconf;
