# 天网哨兵（fwmon）

看住这台机器上所有联网的进程，并且能手起刀落把某个应用的网断掉。

- 谁在联网：应用名、厂商、**哪个用户**开的、占哪个端口、上下行速率、带宽
- 表头上方一条全机总览：上下行两条曲线 + 当前值 + 峰值，看得出整机什么时候起过峰
- 每分钟的心电波形：每个应用一条，看得出谁在喘
- 一键阻断：按进程，不按端口、不按 IP——同一个终端里跑别的程序不受牵连

视觉与「天网机库」同一套 token（`src/theme.rs` 直接沿用）。

## 为什么是两个进程

    fwmon      界面，跑你自己的身份
      │  stdin/stdout 走 NDJSON，一秒一份快照
      ▼
    fwhelper   采集 + 拦截，跑 root（pkexec 拉起）

三个硬事实决定了这个形状，不是设计癖好：

1. **别人的进程只有 root 看得见**。`/proc/<pid>/fd` 非 root 读不到，所以「别的用户名开的进程」在没授权时连名字都拿不到（连接本身仍列得出，会显示「需要授权才能识别」）。
2. **Wayland 下 root 起不了界面**。root 连不上用户的 wayland socket，所以界面必须留在用户身份。
3. **改防火墙本来就要特权**。与其整程序提权，不如只给采集器。

## 每一列从哪来

| 列 | 来源 |
|---|---|
| 应用 | `/proc/<pid>/exe` + `comm`（同一程序多开按「exe + uid」归并） |
| 厂商 | 常见应用映射表 → `dpkg -S` 反查包 → 安装形态兜底（snap / flatpak / /opt / 本地） |
| 用户 | 连接的 socket uid → `/etc/passwd`；非当前用户带黄点 |
| 会话 | 进程父链 → 第一个不是 shell、不是 systemd、也不是它自己的祖先（"谁在动手"） |
| 端口 | `ss` 里的 LISTEN 端口 |
| 域名 | TLS ClientHello 的 SNI，或 DNS 响应里**被查的那个名字**（不是 CDN 链末端）；都要 root 抓包 |
| 账本 | 每应用每分钟的上下行与新建连接数、每次动作（谁/对谁/做了什么/成没成），落在 `/var/lib/skynet-firewall/ledger/` |
| 新建连接 | eBPF（bpftrace）数 `connect` 事件——补上 1 秒采样看不到的短连接（实测盲区 200/200） |
| 上行/下行 | `ss -tanie` 的 `bytes_acked` / `bytes_received`，两次采样差分 |
| 带宽 | 上下行之和 |
| 波形 | 每应用 60 个采样点（一秒一个），手绘折线 |
| 连接 | 详情卡里 `tcp` / `udp` 两个页签，Matrix 配色的等宽终端 |

累计量按应用跨连接累加：下载结束、连接关闭也不归零，所以行序不会跳
（排序键用的是累计流量，单调递增）。

## 阻断是怎么做的

Linux 上没有「按 pid 匹配」的防火墙匹配项（iptables 的 `--pid-owner` 早被移除），
唯一稳的路子是 **cgroup + nftables 的 `socket cgroupv2`**：

1. 把目标进程搬进 `/sys/fs/cgroup/fwmon/<hash>/`
2. 在自建表 `inet fwmon` 里加一条：`socket cgroupv2 level 2 "fwmon/<hash>" drop`
3. **再**按五元组掐掉它已经建立的连接（`ss -K`）

第 3 步不能省：`socket cgroupv2` 看的是 socket **创建时**绑定的 cgroup，
进程搬进去之前建立的长连接不受新规则约束——实测过，规则已在、老连接还在满速跑。

规则是持久的：点一次「拦截」会写进 `/var/lib/skynet-firewall/rules.json`，
关掉界面、重启机器之后规则还在，应用一出现就自动拦住。关窗口只摘掉当前生效的
表，不会忘记规则——要取消只能在界面上逐个解除。

纪律（写在 `guard.rs` 顶部）：只碰自建表、策略恒为 `accept`、每个人搬动前记下原
cgroup 路径并落盘、helper 一死就摘表。手工收拾残局：

    sudo fwhelper --release

## 安全级别（底栏右侧的三档滑块）

| 档 | 入站新连接挡什么 |
|---|---|
| 低 | 什么都不挡，只观测 |
| 中（默认） | `23, 135, 139, 445, 512, 513, 3389, 4899, 5900, 5901, 5938` —— 远程控制 + 老明文协议 |
| 高 | 中级 + `3306, 5432, 6379, 11211, 27017, 9200, 2375, 5985, 5986, 10000` —— 库与管理面板 |

两档都只挡**新建**连接（已建立的不受影响），都带 `iifname != "lo"`：本机 zulip → redis(6379) /
postgres(5432) 走的就是 input 链，不排除回环的话「高」会把自己的服务切断。
刻意**不含 22（SSH）**：这台机器靠它管理，误拦一次就得走到机器跟前。

动滑块时底栏左侧会说一句这一档挡什么；级别存在 `rules.json` 的 `security_level` 里，
换档立刻重建 nft 表，不做增量。

## 已知限制

- **UDP 没有速率**。内核不给 UDP socket 记累计字节，只显示连接、速率记 0。
  QUIC/HTTP3 走的也是 UDP，所以那部分流量在这一版里看不见。
- **域名要 root 才认得出**。靠抓 TLS ClientHello 的 SNI 与 DNS 响应里的 A/AAAA；
  采集器拿不到 CAP_NET_RAW 时只显示 IP（界面上会说明，不装成认得了）。
  站点同时上了 ECH 与 DoH 时没有明文可读，那种情况也跟着退回 IP。
- **需要授权才完整**。不给 root 时只看得到自己用户的进程。
- **不是全流量防火墙**。它是「按应用看和拦」，不做入站规则、不做端口转发。

## 三平台

Linux 已实现。Windows 走 `GetExtendedTcpTable` + WFP（按进程路径的 app-id 过滤）；
macOS 观测靠 `libproc`/`pcblist`，拦截只能走 Network Extension（要签名 + 系统扩展授权）。
落点写在 `src/platform.rs` 顶部，界面只依赖 `Backend` trait。

## 构建与运行

    cargo build --release
    ./scripts/install.sh          # 需要 root，装到 /opt 并配 polkit 规则（只需一次）

装完之后直接用安装路径启动，采集器会静默以 root 运行，不再弹密码框：

    /opt/skynet-firewall/Skynet-Firewall

`./scripts/install.sh` 做三件事：

1. 把 `Skynet-Firewall` / `fwhelper` 装到 `/opt/skynet-firewall`（root 拥有，你改不了它——这是免密的前提，否则用户可写的二进制会被当成提权跳板）
2. 装 polkit action `/usr/share/polkit-1/actions/club.skynet.fwmon.helper.policy`，`exec.path` 写死该路径
3. 装 polkit 规则 `/etc/polkit-1/rules.d/49-skynet-fwmon.rules`：只对本机活跃的 `skynet` 用户放行

别的用户、远程会话、以及任何不在 `/opt/skynet-firewall/fwhelper` 这个路径上的二进制，照样要密码。

回滚：

    sudo rm -f /usr/share/polkit-1/actions/club.skynet.fwmon.helper.policy \
               /etc/polkit-1/rules.d/49-skynet-fwmon.rules
    sudo rm -rf /opt/skynet-firewall
    sudo systemctl restart polkit

开发时直接跑 `./target/release/Skynet-Firewall` 也行，但那条路径不在 polkit 白名单里，仍会弹一次授权。

运维 / 排障子命令：

    fwhelper --once            # 打一份快照就退出
    fwhelper --dump-raw        # 打印 ss 解析结果，跟 ss 原文对账
    fwhelper --release         # 摘表 + 把进程搬回原 cgroup
    fwhelper --set-level high  # 直接把安全级别落到 nft 上（low / medium / high）

QA 旋钮（截图核对用，不设就是正常行为）：

    FWMON_ELEVATE=1 Skynet-Firewall      # 启动就直接 pkexec 起 root 采集器
    FWMON_SELECT=curl Skynet-Firewall    # 启动就选中名为 curl 的应用
    FWMON_QA_BLINK=1 Skynet-Firewall     # 把方向灯钉在「正在亮」的亮度上（闪是动态的，静态截图核不了）
    FWMON_QA_LEVEL=high Skynet-Firewall  # 把底栏滑块钉在某一档并显示说明（只改显示，不动内核规则）
    env -u WAYLAND_DISPLAY Skynet-Firewall   # 强制 X11 窗口（Wayland 下截图工具看不到原生窗口）

## 数据准不准

这一节是给"凭什么信屏幕上的数字"用的。三个脚本都能自己跑：

    sudo scripts/verify.sh         # 拦截是否真的生效（8 项，全部通过才算数）
    sudo scripts/calibrate.sh      # 字节校准：应用层 / 抓包 / 内核三方对账
    python3 scripts/pcap_bytes.py cap.pcap 18081   # 单独数一个 pcap 里的 TCP 载荷

字节校准的实测（loopback，20 MB，分块发送）：

    客户端实际收到     20,000,000 字节
    tcpdump 去重后     20,000,000 字节
    天网哨兵读到       20,000,001 字节

误差 1 字节。这个 1 的来源没查清（可能是内核在计数口径上把某个窗口探测算进去了），
量级上可以忽略，但记在这里，免得以后有人以为它是四舍五入。

**注意口径**：一次性 `sendall` 传大文件会触发 TCP 重传，那时抓包里「含重传」的字节数
会比应用层收到多约 1%（实测 20 MB 多出 196,661 字节，7 个重传包）。
天网哨兵跟的是内核 `bytes_received`，反映的是"内核交上去的字节"，
不是"线上原始字节"。两者在无重传时一致，有重传时按口径各自都对。

校准要看**单条连接**的 `recv`，不能看应用级累计——本机所有 `python3` 进程
（gateway、zulip、hermes）共用一个应用键，累计值会混在一起。这也是
`Conn` 结构里补 `sent`/`recv` 两个字段的原因：速率是差分，对账要绝对值。

## 验证过什么

- 连接数与 `ss -tanie`/`-uanie` 逐条一致（329 = 315−表头 + 16−表头）
- **字节数三方对账**：20 MB 传输，应用层 / tcpdump / 内核计数误差 1 字节（见上一节）
- **端到端 8 项**（`scripts/verify.sh`，sudo 跑）：新连接三态对照、
  已建立的长连接在规则生效后继续传输 1.5 MB（`ct state new` 的意义）、
  内核计数器增长且与程序读回一致、收尾无残留表
- **内核计数器**：规则带 `counter`，顶栏读的是 nft 自己记的包数与字节数；
  `fwhelper --dump-counters` 可单独查
- 限速下载时速率与 `curl` 自报吻合
- 加规则后探测进程 8 次全 fail，删规则后 5 次全 ok，进程迁回、cgroup 目录清空
- 界面里阻断 curl：既有连接被掐断（3 秒内从 1 MB/s 降到 56 字节重传探测），
  应用留在列表里可解除，解除后新连接 HTTP 200
- `cargo test` 77 项：解析、厂商归类、cgroup 命名、nft 脚本只 drop 自己那一条、
  高危端口清单不含 SSH、计数器 JSON 解析（用 nft 的真实输出结构）、
  点开关的完整点击路径、回车与点击同源、定宽列不重叠、
  中英文列宽按字宽算、带宽排序冻结、键盘跟随可见顺序、高危开关跨重启、
  域名归因（真实 DNS 响应、CNAME 链、真实 ClientHello 作夹具）
