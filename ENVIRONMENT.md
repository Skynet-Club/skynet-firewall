# skynet-firewall — Environment variables

自动扫描源码得到的变量清单；不含变量值，也不是完整配置文档。
Windows 上迁移时逐个确认默认值、路径语义和是否需要改为 `%APPDATA%`/`%LOCALAPPDATA%`。

| Variable | 出现文件（示例） |
|---|---|
| `FWMON_NO_ELEVATE` | src/app.rs |
| `FWMON_QA_BLINK` | src/app.rs |
| `FWMON_QA_HIDE` | src/app.rs |
| `FWMON_QA_KEEP` | src/app.rs |
| `FWMON_QA_LEVEL` | src/app.rs |
| `FWMON_QA_MINI` | src/app.rs |
| `FWMON_QA_QUIT` | src/app.rs |
| `FWMON_SELECT` | src/app.rs |
| `HOME` | src/app.rs |
| `PKEXEC_UID` | src/bin/fwhelper.rs |
| `SUDO_UID` | src/bin/fwhelper.rs |
| `WAYLAND_DISPLAY` | src/tray.rs |
