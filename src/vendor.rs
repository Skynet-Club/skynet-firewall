//! 厂商名。分三层：知名应用写死映射 → 发行版包维护者 → 安装形态兜底。
//!
//! 为什么不只用包维护者：Ubuntu 里大半包的主维护者都是 "Ubuntu Developers"，
//! 对「这是谁的东西」没有信息量。所以先按可执行文件名查下表，命中就用真厂商，
//! 没命中的才退回包信息——那至少能证明「它来自发行版仓库」而不是野装的。

use std::collections::HashMap;
use std::process::Command;

/// 可执行文件名（小写，去扩展名）→ 厂商。用户点了「这是谁」的常见软件都在这里。
const KNOWN: &[(&str, &str)] = &[
    ("google-chrome", "Google"),
    ("google-chrome-stable", "Google"),
    ("chrome", "Google"),
    ("chromium", "Chromium 项目"),
    ("msedge", "Microsoft"),
    ("firefox", "Mozilla"),
    ("firefox-esr", "Mozilla"),
    ("thunderbird", "Mozilla"),
    ("code", "Microsoft"),
    ("code-insiders", "Microsoft"),
    ("teams", "Microsoft"),
    ("teams-for-linux", "Microsoft"),
    ("slack", "Slack"),
    ("zoom", "Zoom"),
    ("spotify", "Spotify"),
    ("discord", "Discord"),
    ("telegram-desktop", "Telegram"),
    ("telegram", "Telegram"),
    ("wechat", "腾讯"),
    ("weixin", "腾讯"),
    ("wechatappex", "腾讯"),
    ("wemeetapp", "腾讯"),
    ("qq", "腾讯"),
    ("qqmusic", "腾讯"),
    ("sogoupinyin", "搜狗"),
    ("fcitx5", "fcitx 项目"),
    ("ibus-daemon", "ibus 项目"),
    ("feishu", "字节跳动"),
    ("lark", "字节跳动"),
    ("bytedance-feishu", "字节跳动"),
    ("dingtalk", "阿里巴巴"),
    ("baidunetdisk", "百度"),
    ("wps", "金山办公"),
    ("et", "金山办公"),
    ("wpp", "金山办公"),
    ("steam", "Valve"),
    ("vlc", "VideoLAN"),
    ("obsidian", "Obsidian"),
    ("dropbox", "Dropbox"),
    ("onedrive", "Microsoft"),
    ("node", "OpenJS 基金会"),
    ("python", "Python 软件基金会"),
    ("python3", "Python 软件基金会"),
    ("java", "Oracle / OpenJDK"),
    ("sshd", "OpenSSH"),
    ("ssh", "OpenSSH"),
    ("nginx", "F5 / nginx"),
    ("postgres", "PostgreSQL 全球开发组"),
    ("mysqld", "Oracle"),
    ("redis-server", "Redis"),
    ("rabbitmq-server", "Broadcom / VMware"),
    ("memcached", "Memcached 项目"),
    ("docker", "Docker"),
    ("containerd", "CNCF"),
    ("git", "Software Freedom Conservancy"),
    ("curl", "curl 项目"),
    ("wget", "GNU 项目"),
    ("rsync", "Samba 团队"),
    ("syncthing", "Syncthing 项目"),
    ("transmission-gtk", "Transmission 项目"),
    ("qbittorrent", "QBittorrent 项目"),
];

/// 包名 → 厂商。把「Debian Xxx Maintainers」这类换成更好认的名字。
const PACKAGE_HINTS: &[(&str, &str)] = &[
    ("openssh-server", "OpenSSH"),
    ("openssh-client", "OpenSSH"),
    ("nginx-core", "F5 / nginx"),
    ("nginx", "F5 / nginx"),
    ("postgresql", "PostgreSQL 全球开发组"),
    ("redis-server", "Redis"),
    ("rabbitmq-server", "Broadcom / VMware"),
    ("memcached", "Memcached 项目"),
    ("docker-ce", "Docker"),
    ("iproute2", "Linux 内核工具集"),
    ("systemd", "systemd 项目"),
    ("dbus-daemon", "freedesktop.org"),
    ("python3", "Python 软件基金会"),
    ("zulip-server", "Zulip 项目"),
];

pub struct VendorCache {
    /// exe 绝对路径 → 厂商名
    map: HashMap<String, String>,
}

impl Default for VendorCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VendorCache {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn get(&self, exe: &str) -> Option<&str> {
        self.map.get(exe).map(|s| s.as_str())
    }

    /// 给一批还没查过的可执行文件补厂商名。整批只调两次外部命令。
    pub fn warm(&mut self, exes: &[String]) {
        let todo: Vec<String> = exes
            .iter()
            .filter(|e| !e.is_empty() && !self.map.contains_key(*e))
            .cloned()
            .collect();
        if todo.is_empty() {
            return;
        }

        // 1) 一次性问 dpkg：这些路径属于哪个包。
        let mut pkg_of: HashMap<String, String> = HashMap::new();
        if let Ok(out) = Command::new("dpkg").arg("-S").args(&todo).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                // 形如 "iproute2: /usr/bin/ss"；多路径同一个包时会写 ", /path2"
                let Some((pkg, paths)) = line.split_once(": ") else {
                    continue;
                };
                for p in paths.split(", ") {
                    pkg_of.insert(p.trim().to_string(), pkg.trim().to_string());
                }
            }
        }

        // 2) 一次性问这些包的维护者。
        let pkgs: Vec<String> = pkg_of
            .values()
            .cloned()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let mut maint_of: HashMap<String, String> = HashMap::new();
        if !pkgs.is_empty() {
            let mut cmd = Command::new("dpkg-query");
            cmd.arg("-W")
                .arg("-f=${Package}\t${Maintainer}\n")
                .args(&pkgs);
            if let Ok(out) = cmd.output() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let Some((pkg, maint)) = line.split_once('\t') else {
                        continue;
                    };
                    maint_of.insert(pkg.trim().to_string(), tidy_maintainer(maint));
                }
            }
        }

        for exe in todo {
            self.map
                .insert(exe.clone(), resolve_one(&exe, &pkg_of, &maint_of));
        }
    }
}

fn resolve_one(
    exe: &str,
    pkg_of: &HashMap<String, String>,
    maint_of: &HashMap<String, String>,
) -> String {
    let bin = exe
        .rsplit('/')
        .next()
        .unwrap_or(exe)
        .trim_end_matches(" (deleted)")
        .to_ascii_lowercase();

    if let Some((_, vendor)) = KNOWN.iter().find(|(k, _)| *k == bin) {
        return (*vendor).to_string();
    }

    if let Some(pkg) = pkg_of.get(exe) {
        if let Some((_, v)) = PACKAGE_HINTS.iter().find(|(k, _)| k == pkg) {
            return (*v).to_string();
        }
        if let Some(m) = maint_of.get(pkg) {
            if !m.is_empty() {
                return m.clone();
            }
        }
        return pkg.clone();
    }

    // 3) 不在包管理器里：按装法给个诚实的标签。
    if exe.contains("/snap/") {
        "Snap 应用".into()
    } else if exe.contains("/flatpak/") || exe.contains("/.local/share/flatpak/") {
        "Flatpak 应用".into()
    } else if exe.starts_with("/opt/") {
        "第三方（/opt 安装）".into()
    } else {
        // ~/.local/bin、~/.cargo/bin 以及其它自解压目录都是同一个答案，
        // 没必要再单列一个分支（clippy 的 identical-blocks 就是这么来的）
        "本地安装".into()
    }
}

/// 这几个维护者名字对「这是谁的东西」零信息量，满屏 "Ubuntu Developers"
/// 等于没显示。命中就返回空串，让调用方退回显示包名。
const GENERIC_MAINTAINERS: &[&str] = &[
    "Ubuntu Developers",
    "Ubuntu Core Developers",
    "Ubuntu MOTU Developers",
    "Debian",
    "Debian Developers",
    "Debian QA Group",
];

/// "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>" → "Ubuntu Developers"
fn tidy_maintainer(raw: &str) -> String {
    let name = raw
        .split('<')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_end_matches(',')
        .trim();
    if name.is_empty() || GENERIC_MAINTAINERS.contains(&name) {
        String::new()
    } else {
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_app_wins_over_package() {
        let mut pkg_of = HashMap::new();
        pkg_of.insert(
            "/usr/bin/google-chrome".to_string(),
            "google-chrome-stable".to_string(),
        );
        let m = resolve_one("/usr/bin/google-chrome", &pkg_of, &HashMap::new());
        assert_eq!(m, "Google");
    }

    #[test]
    fn falls_back_to_maintainer() {
        let mut pkg_of = HashMap::new();
        pkg_of.insert("/usr/bin/ss".to_string(), "iproute2".to_string());
        let m = resolve_one("/usr/bin/ss", &pkg_of, &HashMap::new());
        assert_eq!(m, "Linux 内核工具集");
    }

    #[test]
    fn unknown_binary_is_labelled_honestly() {
        let m = resolve_one(
            "/home/skynet/build/my-tool",
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(m, "本地安装");
    }

    #[test]
    fn maintainer_email_is_stripped() {
        assert_eq!(
            tidy_maintainer("Mozilla Team <pkg-mozilla@x.org>"),
            "Mozilla Team"
        );
    }

    /// 满屏 "Ubuntu Developers" 等于没信息量，这类通用值要退回去显示包名。
    #[test]
    fn generic_maintainer_falls_back_to_package() {
        assert_eq!(
            tidy_maintainer("Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>"),
            ""
        );
        let mut pkg_of = HashMap::new();
        pkg_of.insert("/usr/sbin/sshd".to_string(), "openssh-server".to_string());
        let mut maint = HashMap::new();
        maint.insert("openssh-server".to_string(), String::new());
        assert_eq!(resolve_one("/usr/sbin/sshd", &pkg_of, &maint), "OpenSSH");
    }
}
