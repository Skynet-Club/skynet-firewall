//! Windows 配置与拦截规则落盘：统一放在 `%ProgramData%`，**不**放在 exe 同目录。
//!
//! 为什么必须是 %ProgramData%：
//! - exe 目录（`C:\Program Files\…`）普通用户写不进去，升级/卸载也容易留脏文件；
//! - %ProgramData% 是「本机所有用户共享、跨升级保留」的机器级配置位置，服务
//!   （LocalSystem）与 GUI（普通用户）都能读写它；
//! - 卸载时这里就是「要不要删配置」的单一事实源。
//!
//! 文件与 Linux 端 `guard` 的 `rules.json` 同一结构（`version` + `rules` + `security_level`），
//! 只换目录。这样两端语义一致，迁移/对账不用另写一套。

use crate::model::SecurityLevel;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 机器级配置根目录：`%ProgramData%\Skynet-Club\skynet-firewall`。
///
/// 读 `%ProgramData%` 环境变量（Windows 永远会设），兜底 `C:\ProgramData`。
pub fn config_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(base)
        .join("Skynet-Club")
        .join("skynet-firewall")
}

/// 默认落盘文件：`config_dir()\rules.json`。
pub fn rules_path() -> PathBuf {
    config_dir().join("rules.json")
}

/// 用户意图：想让谁断网（`rules`）+ 安全级别（`security_level`）。
///
/// 这份是「意图」，跟「内核里此刻是否真的拦着」分开——关掉界面/重启服务后，
/// 意图还在，服务启动时按意图重新落到 WFP（M2 实现）。升级也不该改掉它。
///
/// `dir` 记着这份配置落盘的位置（默认 %ProgramData%，测试可以指向临时目录），
/// 这样测试之间不会互相踩环境变量。
#[derive(Clone, Debug)]
pub struct Config {
    dir: PathBuf,
    rules: BTreeSet<String>,
    level: SecurityLevel,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dir: config_dir(),
            rules: BTreeSet::new(),
            level: SecurityLevel::Medium,
        }
    }
}

impl Config {
    /// 从默认位置（%ProgramData%）加载。读不到就是一份全新默认配置。
    pub fn load() -> Self {
        Self::load_from(&config_dir())
    }

    /// 从指定目录加载（测试/嵌入式用）。
    pub fn load_from(dir: &Path) -> Self {
        let mut cfg = Self {
            dir: dir.to_path_buf(),
            rules: BTreeSet::new(),
            level: SecurityLevel::Medium,
        };
        if let Ok(text) = std::fs::read_to_string(dir.join("rules.json")) {
            let (rules, level) = parse_rules_doc(&text);
            cfg.rules = rules;
            cfg.level = level.unwrap_or(SecurityLevel::Medium);
        }
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(&self.dir)
    }

    pub fn save_to(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("建配置目录 {} 失败：{e}", dir.display()))?;
        let path = dir.join("rules.json");
        std::fs::write(&path, self.rules_doc().to_string())
            .map_err(|e| format!("写 {} 失败：{e}", path.display()))
    }

    /// 这份配置落盘的位置。
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn rules(&self) -> Vec<String> {
        self.rules.iter().cloned().collect()
    }

    pub fn add_rule(&mut self, key: &str) {
        self.rules.insert(key.to_string());
    }

    pub fn remove_rule(&mut self, key: &str) {
        self.rules.remove(key);
    }

    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    pub fn set_level(&mut self, level: SecurityLevel) {
        self.level = level;
    }

    /// `rules.json` 的内容。写盘和测试共用这一份，避免「测试手抄一份结构、
    /// 正本写另一个键」这种自洽型绿灯。
    fn rules_doc(&self) -> serde_json::Value {
        let rules: Vec<&String> = self.rules.iter().collect();
        serde_json::json!({
            "version": 1,
            "rules": rules,
            "security_level": self.level,
        })
    }
}

/// 解析 rules.json。级别字段缺省回 `None`，调用方退回默认「中」——
/// 老版本文件里没有这个键时，升级不该悄悄改掉用户的安全设置。
fn parse_rules_doc(text: &str) -> (BTreeSet<String>, Option<SecurityLevel>) {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return (BTreeSet::new(), None);
    };
    let rules = doc
        .get("rules")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default();
    let level = doc
        .get("security_level")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            serde_json::from_value::<SecurityLevel>(serde_json::Value::String(s.into())).ok()
        });
    (rules, level)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 配置目录必须在 %ProgramData% 下，绝不能落到 exe 同目录。
    #[test]
    fn config_dir_points_into_program_data_not_exe_dir() {
        let dir = config_dir();
        let exe = std::env::current_exe().expect("拿当前 exe 路径");
        let exe_dir = exe.parent().expect("exe 要有父目录");

        // 不在 exe 同目录
        assert_ne!(dir, exe_dir, "配置不能跟 exe 放一起：{}", dir.display());
        // 落在厂商命名空间 + 本项目目录下
        assert!(
            dir.ends_with("Skynet-Club\\skynet-firewall")
                || dir.ends_with("Skynet-Club/skynet-firewall"),
            "配置目录要有命名空间：{}",
            dir.display()
        );
        // 真实 Windows 上 ProgramData 一定是 C:\ProgramData，必须落在它下面
        if let Ok(pd) = std::env::var("ProgramData") {
            assert!(
                dir.starts_with(&pd),
                "配置要在 %ProgramData% 下：{} vs {}",
                dir.display(),
                pd
            );
        }
    }

    /// 级别按小写序列化：写进 rules.json 的必须是 "low"/"medium"/"high"。
    #[test]
    fn level_serializes_lowercase() {
        let mut c = Config::default();
        c.set_level(SecurityLevel::High);
        let doc = c.rules_doc().to_string();
        assert!(doc.contains(r#""security_level":"high""#), "{doc}");
    }

    /// 规则与级别必须能跨「写盘 → 读盘」往返，且写进指定目录。
    #[test]
    fn config_round_trips_through_file() {
        let tmp = std::env::temp_dir().join("skynet-firewall-winconf-rt");
        let _ = std::fs::remove_dir_all(&tmp);

        let mut c = Config::load_from(&tmp);
        c.add_rule(r"C:\Program Files\WeChat\WeChat.exe#0");
        c.add_rule(r"C:\Program Files\Feishu\Feishu.exe#0");
        c.set_level(SecurityLevel::High);
        c.save_to(&tmp).expect("写盘");

        let loaded = Config::load_from(&tmp);
        assert_eq!(loaded.rules().len(), 2);
        assert!(loaded.rules().iter().any(|r| r.contains("WeChat.exe")));
        assert_eq!(loaded.level(), SecurityLevel::High);
        assert!(tmp.join("rules.json").exists(), "文件要落在指定目录");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 坏文件不能 panic，也不能当成某一档；缺字段退回默认「中」。
    #[test]
    fn parse_is_robust() {
        let (rules, lv) = parse_rules_doc("not json");
        assert!(rules.is_empty());
        assert_eq!(lv, None);

        let (rules, lv) =
            parse_rules_doc(r#"{"version":1,"rules":["a#0"],"security_level":"low"}"#);
        assert_eq!(rules.len(), 1);
        assert_eq!(lv, Some(SecurityLevel::Low));
    }
}
