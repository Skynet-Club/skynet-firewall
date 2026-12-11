# 天网哨兵 / Sentinel

- 仓库目录：`skynet-firewall`
- 当前版本：1.0.76
- 当前提交：`b182866`（分支 `main`）
- 工作树状态：干净
- 迁移包生成日期：2026-12-02

## 这是什么

看住这台机器上所有联网进程，并按应用阻断网络；GUI `fwmon` + 特权 helper `fwhelper`。

## 技术栈

Rust 2021；eframe/egui 0.36（glow）；eBPF 事件源、`/proc`、Linux 网络过滤/阻断；ksni D-Bus 托盘；libc 信号与 uid 处理。

## 代码入口

- `src/bin/fwmon.rs`: GUI，普通用户身份
- `src/bin/fwhelper.rs`: 特权 helper
- `src/ebpf.rs`: eBPF 事件源
- `src/guard.rs`: 阻断/守卫逻辑
- `src/platform.rs`: 平台适配
- `scripts/`: verify、校准、阻断实验、pcap 统计

## 构建与测试

```bash
cargo test
cargo build --release
# 需要 Linux 权限/环境才能完整运行
./scripts/verify.sh
```

## 文档索引

- `README.md`：产品目标、双进程架构、界面
- `CHANGELOG.md`：1.0.x 变更
- `scripts/`：验证和实验脚本
- `packaging/`：Linux helper policy

## 当前上下文

- `git-history.bundle` 保留完整 git 历史；工作树源码是当前实际状态。
- 迁移包没有带 `target/`、`dist/`、`.venv/`、运行时数据库/密钥；第一次构建前按 README/MANUAL 生成本地配置。
- 详细 Windows 风险见同目录 `WINDOWS-MIGRATION.md`；未提交源码见 `WORKTREE*.patch`（如有）。

- `ENVIRONMENT.md`：自动扫描的环境变量清单
- `.github/workflows/windows-ci.yml`：Windows CI 基线
