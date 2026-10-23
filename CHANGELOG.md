# 更新日志

## 1.0.0

第一版：看得见 + 拦得住。

- 联网进程列表：应用名、厂商、所属用户、监听端口、上行/下行、带宽；别人用户开的进程带黄点标记
- 每个应用一条 60 秒心电波形，手绘折线，数值右对齐定宽列（数值变化不引起任何位移）
- 按应用阻断/放行：自建 cgroup + nftables `socket cgroupv2`，并掐掉既有连接
- 阻断状态跨进程重启维持（新 pid 自动拉回受控 cgroup）
- 未授权时点开关会明确说「要先授权」，不静默
- 关窗口、总闸关闭、helper 退出三条路都会摘表并把进程搬回原 cgroup
- 采集器与界面分进程：界面留在用户身份（Wayland 下 root 起不了界面）
- `fwhelper --once / --dump-raw / --release` 三个排障入口
- Windows / macOS 的落点写在 `platform.rs`，界面只依赖 `Backend` trait
