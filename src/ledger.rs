//! 账本：把「此刻」变成「可回溯」。
//!
//! 三件事必须能回答，否则这个产品只是块表盘：
//! 1. 昨天谁传了 500MB —— `Flow` 记录（每应用每分钟一行，不是每帧一行）
//! 2. 这条规则是谁在何时加的 —— `Action` 记录（拦截 / 解除 / 关进程 / 改级别）
//! 3. 那一刻谁在联网 —— 按分钟回看 `Flow`
//!
//! 格式是 append-only 的 JSONL，一天一个文件：
//! `/var/lib/skynet-firewall/ledger/ledger-<天数>.jsonl`
//!
//! 为什么不用 SQLite：这个账本只需要「追加 + 顺序扫」，JSONL 零依赖、能直接 `tail -f`、
//! 写坏了只坏一行。将来查询复杂了再换，格式有 `version` 字段留余地。
//!
//! 为什么放 /var/lib 而不是家目录：**账本是证据**，不能放在被审计方能改的地方。
//! 目录归 root、文件 644，界面只读。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// 账本目录（root 拥有；界面只读）。
pub const DIR: &str = "/var/lib/skynet-firewall/ledger";

/// 一条账目。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    /// 一段时间内某个应用的流量增量。
    Flow {
        ts: u64,
        /// 采集器实例的启动时刻。重启接力时同一分钟会有多行（各记自己那段），
        /// 聚合要相加；有这个字段才看得出哪几行来自同一个进程。
        #[serde(default)]
        run: u64,
        /// AppNet.key（exe#uid），跨天稳定
        key: String,
        name: String,
        #[serde(default)]
        session: String,
        up: u64,
        down: u64,
        /// 这一分钟新建的对外连接数（eBPF 口径；没有事件源时为 0）
        #[serde(default)]
        connects: u64,
    },
    /// 一次动作：谁、对谁、做什么、成没成。
    Action {
        ts: u64,
        /// 操作者：`ui`（屏幕上点的）或将来 `agent`。
        actor: String,
        /// block / unblock / kill / level
        what: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        detail: String,
        ok: bool,
    },
}

impl Record {
    pub fn ts(&self) -> u64 {
        match self {
            Record::Flow { ts, .. } | Record::Action { ts, .. } => *ts,
        }
    }
}

/// 天序号（Unix 天）。文件名与查询都用它，避免引日期库。
pub fn day_of(ts: u64) -> u64 {
    ts / 86_400
}

/// 某一天的账本路径。
pub fn path_for(dir: &Path, day: u64) -> PathBuf {
    dir.join(format!("ledger-{day}.jsonl"))
}

pub struct Ledger {
    dir: PathBuf,
    /// 本进程写过的最新一天（用来避免每行都 `create_dir_all`）
    ready: Option<u64>,
}

impl Ledger {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            ready: None,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 追加一条。失败不 panic——账本写不进去不该让采集器倒下。
    pub fn append(&mut self, rec: &Record) -> Result<(), String> {
        let day = day_of(rec.ts());
        if self.ready != Some(day) {
            std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
            self.ready = Some(day);
        }
        let path = path_for(&self.dir, day);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        // 新文件设成 644：账本是证据，同组也不该能改（root 写不受权限限制）
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if f.metadata().map(|m| m.len()).unwrap_or(1) == 0 {
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            }
        }
        let line = serde_json::to_string(rec).map_err(|e| e.to_string())?;
        // 一次 write 写完一行（< PIPE_BUF 与常见 4K 页），正常不会出现半行
        writeln!(f, "{line}").map_err(|e| e.to_string())
    }

    /// 读某天的全部账目（坏行跳过，一行坏不该毁整本）。
    pub fn read_day(&self, day: u64) -> Vec<Record> {
        let Ok(text) = std::fs::read_to_string(path_for(&self.dir, day)) else {
            return Vec::new();
        };
        parse_lines(&text)
    }

    /// 最近 n 条（跨天往前找）。
    pub fn tail(&self, now: u64, n: usize) -> Vec<Record> {
        let mut out = Vec::new();
        let mut day = day_of(now);
        while out.len() < n {
            let mut recs = self.read_day(day);
            if !recs.is_empty() {
                recs.reverse();
                out.extend(recs.into_iter().take(n - out.len()));
            }
            if day == 0 {
                break;
            }
            day -= 1;
        }
        out.reverse();
        out
    }

    /// 从 `since` 起到现在，按应用聚合流量（上/下行字节），按总量倒序。
    pub fn top(&self, now: u64, since: u64) -> Vec<(String, String, u64, u64)> {
        let mut agg: HashMap<String, (String, u64, u64)> = HashMap::new();
        let first = day_of(since);
        let last = day_of(now);
        for day in first..=last {
            for r in self.read_day(day) {
                if let Record::Flow {
                    ts,
                    key,
                    name,
                    up,
                    down,
                    ..
                } = r
                {
                    if ts < since || ts > now {
                        continue;
                    }
                    let e = agg.entry(key).or_insert((name, 0, 0));
                    e.1 += up;
                    e.2 += down;
                }
            }
        }
        let mut v: Vec<(String, String, u64, u64)> = agg
            .into_iter()
            .map(|(k, (name, up, down))| (k, name, up, down))
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.2 + a.3));
        v
    }

    /// 只保留最近 `keep_days` 天（启动时调一次）。
    pub fn prune(&self, now: u64, keep_days: u64) -> usize {
        let oldest = day_of(now).saturating_sub(keep_days);
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut removed = 0;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(day) = name
                .strip_prefix("ledger-")
                .and_then(|s| s.strip_suffix(".jsonl"))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if day < oldest && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

/// Unix 秒 → 本地时间 `2026-10-27 05:12`。
///
/// 用 libc 的 localtime_r 而不是自己算：账本是给人看的，写 UTC 他要自己换算，
/// 而 +8 硬编码在夏令时国家就是错的。
#[cfg(target_os = "linux")]
pub fn fmt_time(ts: u64) -> String {
    let t = ts as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::localtime_r(&t, &mut tm) };
    if ok.is_null() {
        return format!("ts={ts}");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

/// 非 Linux 平台暂不落账本（Windows 后端由 M1 并行实现），给一个确定的 UTC 时间。
/// 形状与 Linux 的本地时间一致（`YYYY-MM-DD HH:MM`），便于同一条测试校验。
#[cfg(not(target_os = "linux"))]
pub fn fmt_time(ts: u64) -> String {
    let secs = ts % 86_400;
    let (y, m, d) = civil_from_days((ts / 86_400) as i64);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Unix 天数 → (年, 月, 日)。Howard Hinnant 的 civil_from_days 算法。
#[cfg(not(target_os = "linux"))]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 解析 JSONL：坏行跳过。
pub fn parse_lines(text: &str) -> Vec<Record> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Record>(l).ok())
        .collect()
}

/// 从两次快照算出「每应用新增了多少字节」。
///
/// 关键：**首帧只立基线，不记账**。`AppNet.total_up` 是「当前活着的连接自建立以来的累计」，
/// 不是「这个进程新传的」——helper 重启后第一帧若拿它当增量，整个应用的累计值会被记成
/// 「这一分钟传了 100MB」，账本就虚高了。这个问题只有对账才发现得了，所以写死在函数里。
///
/// 应用消失再回来（累计值归零）时用 `saturating_sub`，宁可少记一次也不记成天文数字。
pub fn flow_deltas(
    prev: &mut HashMap<String, (u64, u64)>,
    apps: &[crate::model::AppNet],
) -> Vec<(String, String, String, u64, u64, u64)> {
    let mut out = Vec::new();
    for a in apps {
        if let Some((pu, pd)) = prev.get(&a.key).copied() {
            let du = a.total_up.saturating_sub(pu);
            let dd = a.total_down.saturating_sub(pd);
            // 连接事件不是累计值，没法差分：它就是「这一秒新建了几个」，直接带上
            if du > 0 || dd > 0 || a.connects_per_sec > 0 {
                out.push((
                    a.key.clone(),
                    a.name.clone(),
                    a.session.clone(),
                    du,
                    dd,
                    a.connects_per_sec,
                ));
            }
        }
        // 首次见到这个应用：只立基线，不记流量。
        prev.insert(a.key.clone(), (a.total_up, a.total_down));
    }
    out
}

/// 把「每应用的增量」攒成一条 Flow。
///
/// 采集器每秒一帧，但账本按分钟落一次——30 个应用 × 1440 分钟/天 = 4 万多行，
/// 一天 5MB 上下；再密就没有意义了，反而把盘写热。
#[derive(Default)]
pub struct FlowBucket {
    /// 记录本桶由哪个采集器实例产生（0 = 测试/未知）
    run: u64,
    /// 当前桶属于哪一分钟
    minute: Option<u64>,
    /// key → (name, session, up, down, connects)
    acc: HashMap<String, (String, String, u64, u64, u64)>,
}

impl FlowBucket {
    pub fn new(run: u64) -> Self {
        Self {
            run,
            ..Default::default()
        }
    }

    /// 喂一帧的增量。返回「该落盘的那一分钟的记录」（换分钟时才有值）。
    pub fn push(
        &mut self,
        ts: u64,
        deltas: &[(String, String, String, u64, u64, u64)],
    ) -> Option<Vec<Record>> {
        let minute = ts / 60;
        let mut flushed = None;
        if let Some(cur) = self.minute {
            if cur != minute {
                flushed = Some(self.drain());
                self.minute = Some(minute);
            }
        } else {
            self.minute = Some(minute);
        }
        for (key, name, session, up, down, connects) in deltas {
            let e = self
                .acc
                .entry(key.clone())
                .or_insert_with(|| (name.clone(), session.clone(), 0, 0, 0));
            e.2 += up;
            e.3 += down;
            e.4 += connects;
        }
        flushed
    }

    /// 把攒下的写成记录并清空。空桶不出记录。
    pub fn drain(&mut self) -> Vec<Record> {
        let ts = self.minute.map(|m| m * 60).unwrap_or(0);
        let mut out = Vec::new();
        for (key, (name, session, up, down, connects)) in self.acc.drain() {
            if up == 0 && down == 0 && connects == 0 {
                continue; // 一分钟没动过的应用不值得记一行
            }
            out.push(Record::Flow {
                ts,
                run: self.run,
                key,
                name,
                session,
                up,
                down,
                connects,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "fwledger-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn flow(ts: u64, key: &str, up: u64, down: u64) -> Record {
        Record::Flow {
            ts,
            run: 0,
            key: key.into(),
            name: "curl".into(),
            session: "hermes(1)".into(),
            up,
            down,
            connects: 0,
        }
    }

    #[test]
    fn append_then_read_back() {
        let dir = tmpdir("append");
        let mut l = Ledger::new(&dir);
        let ts = 1_700_000_000;
        l.append(&flow(ts, "/usr/bin/curl#1000", 100, 900)).unwrap();
        l.append(&Record::Action {
            ts,
            actor: "ui".into(),
            what: "block".into(),
            target: "/usr/bin/chrome#1000".into(),
            detail: "用户点了拦截".into(),
            ok: true,
        })
        .unwrap();
        let got = l.read_day(day_of(ts));
        assert_eq!(got.len(), 2, "两条都要读回来");
        assert!(matches!(
            got[0],
            Record::Flow {
                up: 100,
                down: 900,
                ..
            }
        ));
        assert!(matches!(got[1], Record::Action { ok: true, .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 跨天要写进不同文件（不然一天的账本会无限长）。
    #[test]
    fn days_go_to_different_files() {
        let dir = tmpdir("days");
        let mut l = Ledger::new(&dir);
        let d1 = 20_000; // 第 20000 天
        let d2 = d1 + 1;
        l.append(&flow(d1 * 86_400 + 10, "k", 1, 2)).unwrap();
        l.append(&flow(d2 * 86_400 + 10, "k", 3, 4)).unwrap();
        assert!(path_for(&dir, d1).exists() && path_for(&dir, d2).exists());
        assert_eq!(l.read_day(d1).len(), 1);
        assert_eq!(l.read_day(d2).len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 坏行不能让整本账读不出来。
    #[test]
    fn bad_lines_are_skipped() {
        let dir = tmpdir("bad");
        let mut l = Ledger::new(&dir);
        let ts = 1_700_000_000;
        l.append(&flow(ts, "k", 1, 1)).unwrap();
        let p = path_for(&dir, day_of(ts));
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "{{ not json").unwrap();
        writeln!(f).unwrap();
        f.flush().unwrap();
        l.append(&flow(ts, "k", 2, 2)).unwrap();
        assert_eq!(l.read_day(day_of(ts)).len(), 2, "坏行跳过，好的照读");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn top_aggregates_and_filters_by_window() {
        let dir = tmpdir("top");
        let mut l = Ledger::new(&dir);
        let now = 1_700_000_000;
        l.append(&flow(now - 3600, "a", 10, 90)).unwrap();
        l.append(&flow(now - 60, "a", 5, 5)).unwrap();
        l.append(&flow(now - 60, "b", 1, 1)).unwrap();
        // 窗口外的（两天前）不该算
        l.append(&flow(now - 172_800, "c", 999, 999)).unwrap();
        let top = l.top(now, now - 7200);
        assert_eq!(top.len(), 2, "只算窗口内的两个应用：{top:?}");
        assert_eq!(top[0].0, "a", "总量大的排前面");
        assert_eq!((top[0].2, top[0].3), (15, 95), "同应用跨分钟要累加");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 分钟分桶：同一分钟多帧只累加，换分钟才吐出上一分钟。
    #[test]
    fn flow_bucket_flushes_on_minute_change() {
        let mut b = FlowBucket::default();
        let base = 1_700_000_000u64; // 对齐到分钟边界
        let minute = base / 60 * 60;
        let d = |up: u64, down: u64| {
            vec![(
                "/usr/bin/curl#1000".to_string(),
                "curl".to_string(),
                "hermes(1)".to_string(),
                up,
                down,
                0u64,
            )]
        };
        // 同一分钟三帧
        assert!(b.push(minute + 1, &d(10, 20)).is_none());
        assert!(b.push(minute + 2, &d(10, 20)).is_none());
        assert!(
            b.push(minute + 3, &d(0, 0)).is_none(),
            "第三帧没流量，只是累加 0"
        );
        // 换分钟 → 吐出上一分钟，累加值正确
        let out = b.push(minute + 61, &d(1, 1)).expect("换分钟必须吐出一条");
        assert_eq!(out.len(), 1);
        match &out[0] {
            Record::Flow { ts, up, down, .. } => {
                assert_eq!(*ts, minute, "桶的时间戳是这一分钟的起点");
                assert_eq!((*up, *down), (20, 40), "两帧要累加");
            }
            other => panic!("应该是 Flow：{other:?}"),
        }
    }

    /// 一分钟完全没流量就不写行，避免账本被空记录灌满。
    #[test]
    fn idle_minute_produces_no_rows() {
        let mut b = FlowBucket::default();
        let base = 1_700_000_000u64 / 60 * 60;
        b.push(base, &[]);
        let out = b.push(base + 60, &[]);
        assert!(out.as_ref().map(|v| v.is_empty()).unwrap_or(true));
    }

    #[test]
    fn tail_walks_back_across_days() {
        let dir = tmpdir("tail");
        let mut l = Ledger::new(&dir);
        let now = 20_001 * 86_400 + 500;
        l.append(&flow(20_000 * 86_400 + 100, "old", 1, 1)).unwrap();
        l.append(&flow(now - 10, "new", 2, 2)).unwrap();
        let t = l.tail(now, 5);
        assert_eq!(t.len(), 2);
        assert_eq!(t[1].ts(), now - 10, "最后一条是最新的");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn time_format_has_the_expected_shape() {
        let s = fmt_time(1_700_000_000);
        // 具体时区随环境变，不断言数值；只要求「YYYY-MM-DD HH:MM」
        assert_eq!(s.len(), 16, "格式不对：{s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[13..14], ":");
        assert!(
            s.starts_with("2023") || s.starts_with("2024"),
            "1.7e9 秒是 2023 年末：{s}"
        );
    }

    fn app(key: &str, up: u64, down: u64) -> crate::model::AppNet {
        crate::model::AppNet {
            key: key.into(),
            name: key.rsplit('/').next().unwrap_or(key).into(),
            total_up: up,
            total_down: down,
            session: "hermes(1)".into(),
            ..Default::default()
        }
    }

    /// 首帧不能记账：否则 helper 每次重启都把应用的历史累计记成「这一分钟」的量。
    #[test]
    fn first_sight_establishes_baseline_only() {
        let mut prev = HashMap::new();
        let apps = vec![app("/usr/bin/curl#1000", 1000, 9000)];
        let d = flow_deltas(&mut prev, &apps);
        assert!(d.is_empty(), "首帧不该产生任何增量：{d:?}");
        assert_eq!(
            prev.get("/usr/bin/curl#1000"),
            Some(&(1000, 9000)),
            "基线要记住"
        );

        // 第二帧才记差值
        let apps = vec![app("/usr/bin/curl#1000", 1500, 9500)];
        let d = flow_deltas(&mut prev, &apps);
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].3, d[0].4), (500, 500), "只记 500/500，不是全量");
    }

    /// 应用重开（累计值归零）不该记成巨大的负数或天文数字。
    #[test]
    fn counter_reset_does_not_inflate() {
        let mut prev = HashMap::new();
        flow_deltas(&mut prev, &[app("/usr/bin/x#1000", 500, 500)]);
        let d = flow_deltas(&mut prev, &[app("/usr/bin/x#1000", 0, 0)]);
        assert!(d.is_empty(), "归零等于没新增：{d:?}");
        assert_eq!(prev.get("/usr/bin/x#1000"), Some(&(0, 0)));
        // 归零后重新累计的部分照常记
        let d = flow_deltas(&mut prev, &[app("/usr/bin/x#1000", 30, 70)]);
        assert_eq!((d[0].3, d[0].4), (30, 70));
    }

    #[test]
    fn prune_drops_old_files_only() {
        let dir = tmpdir("prune");
        let mut l = Ledger::new(&dir);
        let today = 20_010u64;
        for d in [today - 20, today - 3, today] {
            l.append(&flow(d * 86_400 + 1, "k", 1, 1)).unwrap();
        }
        let removed = l.prune(today * 86_400 + 5, 14);
        assert_eq!(removed, 1, "只删 14 天前那一个");
        assert!(path_for(&dir, today).exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
