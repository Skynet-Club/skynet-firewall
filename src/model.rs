//! 采集端与界面之间流动的数据。全部跨平台，不含任何 Linux 专有字段。

use serde::{Deserialize, Serialize};

/// 安全级别。三档都只影响**入站**的自动拦截，应用级的按应用拦截另算。
///
/// - `Low`：只观测，不自动挡任何东西
/// - `Medium`：挡远程控制与老明文协议（RDP/VNC/Telnet/SMB…）的新建连接
/// - `High`：中级 + 数据库与管理面板（MySQL/Postgres/Redis/Mongo/ES/WinRM…）
///
/// 两档都排除回环：本机 zulip → redis(6379)/postgres(5432) 走的就是 input 链，
/// 不排除 lo 的话「高级」会把自己的服务断掉。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityLevel {
    Low,
    #[default]
    Medium,
    High,
}

impl SecurityLevel {
    pub fn label(self) -> &'static str {
        match self {
            SecurityLevel::Low => "低",
            SecurityLevel::Medium => "中",
            SecurityLevel::High => "高",
        }
    }

    /// 底栏切换时显示在左侧的一句说明（要短，底栏只有一行）。
    pub fn desc(self) -> &'static str {
        match self {
            SecurityLevel::Low => "低 · 只观测，不自动挡任何东西",
            SecurityLevel::Medium => "中 · 挡掉 RDP / VNC / Telnet / SMB 等 11 个端口的入站新连接",
            SecurityLevel::High => {
                "高 · 再加 3306 / 5432 / 6379 / 11211 / 9200 等 10 个库与管理端口（仅外部）"
            }
        }
    }
}

/// 一条网络连接。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Conn {
    pub proto: String,
    pub local_port: u16,
    pub peer: String,
    pub state: String,
    pub listen: bool,
    pub up_bps: f64,
    pub down_bps: f64,
    /// 这条连接累计发/收的字节（内核 bytes_acked / bytes_received）。
    /// 速率是差分，这两个是绝对值——校准和对账都靠它。
    #[serde(default)]
    pub sent: u64,
    #[serde(default)]
    pub recv: u64,
    /// 对端的域名（TLS SNI 或 DNS 答案）。抓不到就是空串——界面照实显示 IP，
    /// 不拿 PTR 反查出来的路人名字冒充。
    #[serde(default)]
    pub domain: String,
}

/// 一个应用（按可执行文件 + 用户归并，多进程算同一个应用）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppNet {
    /// 稳定标识：exe 路径 + uid。开关状态按它记。
    pub key: String,
    pub name: String,
    pub exe: String,
    pub vendor: String,
    pub uid: u32,
    pub user: String,
    /// 是否当前用户开的。false = 别的用户/系统服务。
    pub mine: bool,
    pub pids: Vec<i32>,
    pub conns: usize,
    pub listen_ports: Vec<u16>,
    pub up_bps: f64,
    pub down_bps: f64,
    pub total_up: u64,
    pub total_down: u64,
    /// 本采样周期（约 1 秒）新建的对外连接数。来自 eBPF 的 connect 事件，
    /// 补上 ss 采样看不到的短连接（实测盲区 200/200）。没有事件源时恒为 0。
    #[serde(default)]
    pub connects_per_sec: u64,
    pub blocked: bool,
    /// 谁拉起的这个应用（通常是 agent 或终端）。空 = 祖先链上没有有意义的东西，
    /// 界面就不显示这一行，不编一个假来源。
    #[serde(default)]
    pub session: String,
    /// 这个应用正在跟哪些域名说话（去重，最多 8 个；抓不到就是空）。
    #[serde(default)]
    pub domains: Vec<String>,
    /// 详情面板用，最多前 30 条。
    pub conn_list: Vec<Conn>,
}

impl AppNet {
    pub fn bps(&self) -> f64 {
        self.up_bps + self.down_bps
    }
}

/// helper 每秒发一份。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub ts: u64,
    /// 采集器是否拿到了特权（false 时只看得见自己用户的进程）。
    pub privileged: bool,
    pub apps: Vec<AppNet>,
    /// 采集出错时告诉界面上的人，而不是静默显示 0。
    pub error: Option<String>,
    /// 内核计数器：nft 记下的「拦了多少包 / 多少字节」。
    /// 这是「拦截真的生效」的第三方证据——不是我们数的。
    #[serde(default)]
    pub blocked_pkts: u64,
    #[serde(default)]
    pub blocked_bytes: u64,
    /// 高危端口防护是否开着
    #[serde(default)]
    pub security_level: SecurityLevel,
    /// 旧字段：1.0.44 及以前是二态开关。留着让老快照仍能读，界面不再用它。
    #[serde(default)]
    pub high_risk_guard: bool,
    /// 用户设的拦截规则总数（含应用当前没开着的）。界面统计用它，
    /// 而不是「当前生效的条数」——后者会随应用开关而跳动。
    #[serde(default)]
    pub rule_count: usize,
    /// 最近一次拦截操作的结果（成功也报一句）。helper 是 root，
    /// 它失败的原因界面看不到，必须走这条通道回传，否则用户点了没反应。
    pub notice: Option<String>,
}

/// 界面 → helper 的命令。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Cmd {
    /// 阻断该应用的所有出站流量。
    Block { key: String },
    /// 解除阻断。
    Unblock { key: String },
    /// 向该应用的进程发送 SIGTERM（关进程）。不可逆，界面侧带二次确认。
    /// `exe` 是发信号前用来核对进程身份的可执行路径：pid 会复用，
    /// 不核对就可能打死一个刚好占用了同一个 pid 的无关进程。
    Kill { key: String, exe: String },
    /// 切换安全级别（决定 input 链上挡哪一批端口）。
    SetLevel { level: SecurityLevel },
    /// 停掉整张拦截表、把所有进程迁回原 cgroup。GUI 关闭时发。
    Release,
    /// 退出。
    Quit,
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 人读的速率。数值与单位分开返回，界面按定宽列排版，避免数字变长时列跳动。
/// 人读速率。按 1000 进位（不按 1024）：1020 KB/s 会显示成 1.02 MB/s，
/// 少一位数字就不会撑破定宽列。
pub fn human_rate(bps: f64) -> (String, &'static str) {
    const K: f64 = 1000.0;
    if bps < K {
        (format!("{bps:.0}"), "B/s")
    } else if bps < K * K {
        (format!("{:.1}", bps / K), "KB/s")
    } else if bps < K * K * K {
        (format!("{:.2}", bps / (K * K)), "MB/s")
    } else {
        (format!("{:.2}", bps / (K * K * K)), "GB/s")
    }
}

/// 累计字节。进位用 1000 跟 human_rate 保持一致——同一个界面上两套进位基
/// （一个 1000 一个 1024）会让人对不上账。
pub fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < U.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} {}", U[i])
    } else {
        format!("{v:.1} {}", U[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_switches_unit_at_1000() {
        assert_eq!(human_rate(999.0).1, "B/s");
        assert_eq!(human_rate(1000.0).1, "KB/s");
        assert_eq!(human_rate(1_000_000.0).1, "MB/s");
        // 最长的字符串也不能超出一列："999.99 MB/s" 11 字符
        let (v, u) = human_rate(999_990_000.0);
        assert!(format!("{v} {u}").chars().count() <= 11);
    }

    /// 级别按小写序列化：写进 rules.json 的必须是 "low"/"medium"/"high"，
    /// 界面的命令也是同一个词，两边不会各说一套。
    #[test]
    fn security_level_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&SecurityLevel::Low).unwrap(),
            "\"low\""
        );
        assert_eq!(
            serde_json::to_string(&SecurityLevel::Medium).unwrap(),
            "\"medium\""
        );
        assert_eq!(
            serde_json::to_string(&SecurityLevel::High).unwrap(),
            "\"high\""
        );
        let c = Cmd::SetLevel {
            level: SecurityLevel::High,
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"type":"set_level","level":"high"}"#
        );
        // 缺字段的快照也要读得出来（老 helper 发的 payload）
        let snap: Snapshot =
            serde_json::from_str(r#"{"ts":1,"privileged":false,"apps":[]}"#).unwrap();
        assert_eq!(snap.security_level, SecurityLevel::Medium, "缺省是中");
    }

    #[test]
    fn cmd_roundtrips_as_tagged_json() {
        let s = serde_json::to_string(&Cmd::Block { key: "k".into() }).unwrap();
        assert_eq!(s, r#"{"type":"block","key":"k"}"#);
        match serde_json::from_str::<Cmd>(&s).unwrap() {
            Cmd::Block { key } => assert_eq!(key, "k"),
            _ => panic!("wrong variant"),
        }
        let s = serde_json::to_string(&Cmd::Release).unwrap();
        assert_eq!(s, r#"{"type":"release"}"#);
    }
}
