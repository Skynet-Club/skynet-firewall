# 天网哨兵 — Windows 迁移

## 结论

**这是六个项目里 Windows 风险最高的一个。**

Linux 依赖：
- eBPF 事件源
- `/proc` 扫描
- nftables/iptables 或等价内核过滤
- D-Bus/SNI 托盘
- `libc::getuid`、`SIGUSR1`、pid 存活检查

Windows 对应：
- 连接/进程映射：`GetExtendedTcpTable`、Toolhelp、ETW
- 阻断：Windows Filtering Platform (WFP) 或 Windows Firewall API
- 服务化：Windows Service + 管理员/UAC
- 托盘：`tray-icon`/Shell_NotifyIcon
- 进程控制：Job Object / 显式进程清理

**建议**：先做“只观测、不阻断”的 Windows 技术验证（WFP/ETW 能否拿到进程→连接→速率），再决定是否投入驱动签名和 WFP callout。不要直接移植 eBPF 层。

**验收**：能列出真实进程连接和速率；阻断一个测试应用不影响同终端其他程序；卸载 helper 不留服务/过滤器。

## 通用前提

先读顶层 `WINDOWS-MIGRATION.md` 和 `RESTORE.md`。所有项目共同要处理：
路径/编码、PTY/进程、Unix socket/服务化、托盘、安装包与代码签名、Windows CI。

## 本项目的验收

- 干净 Windows 机器按 `PROJECT.md` 能构建；
- 原有测试通过，或明确列出 `#[cfg(windows)]` 跳过项；
- 至少一个真实任务端到端可用；
- 安装/卸载/升级不破坏用户数据；
- 不把 token、数据库、用户配置带进安装包。
