//! 域名归因：把「对端 IP」翻成人认识的名字。
//!
//! 为什么必须抓包：`ss` 只给 IP 和端口，内核里没有「这条连接属于哪个域名」这种记账。
//! 两个来源，SNI 优先：
//!   1. TLS ClientHello 里的 SNI —— HTTPS 明文可见（除非站点上了 ECH）
//!   2. DNS 响应里的 A/AAAA —— 覆盖非 TLS 连接，以及 QUIC 这种看不到 SNI 的流量
//!
//! 抓包要 CAP_NET_RAW，也就是只有 root 的采集器做得到。拿不到权限时域名留空、界面如实说明，
//! 不猜、不拿 PTR 反查的路人名字冒充。
//!
//! 已知限制（写在这里，别让人以为是 bug）：
//! - DoH / DoT 加密了 DNS，只能靠 SNI 补
//! - ECH 加密了 SNI，只能靠 DNS 补；两者都加密就看不见
//! - 只认首个 IPv4/IPv6 头，不追 IPv6 扩展头链（极少见，且扩展头里没有域名）

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 一条名字记多久。DNS 的 TTL 各不相同，统一 5 分钟——比这更旧的名字对排障没意义。
const TTL: Duration = Duration::from_secs(300);
/// 最多记多少个 IP。超了先清过期的，还超就整体降级（宁可丢历史，不占内存）。
const MAX_ENTRIES: usize = 4096;

/// 这个 IP 上的名字值不值得记。
///
/// loopback 一律不记：本机 127.0.0.1 后面同时跑着几十个服务（zulip 9800、memcached 11211、
/// postgres 5432、uwsgi …），某个域名的 A 记录指向 127.0.0.1 只能说明「这个服务在本机」，
/// 不能说明「这条连接就是它」。实测：club.skynet.club 被挂到了 memcached 的连接上。
fn worth_keeping(ip: &IpAddr) -> bool {
    !ip.is_loopback()
}

struct Entry {
    name: String,
    at: Instant,
    /// 来自 SNI 的名字比来自 DNS 的更贴近「这条连接在跟谁说话」：
    /// 一个 IP 后面可能是几十个站点（CDN），DNS 只知道解析过谁。
    from_sni: bool,
}

/// IP → 域名。采集端与抓包线程共用一份，用 Mutex 串起来（每秒几百个包，锁很短）。
#[derive(Default)]
pub struct NameCache {
    map: HashMap<IpAddr, Entry>,
}

impl NameCache {
    pub fn get(&self, ip: &IpAddr) -> Option<&str> {
        self.map
            .get(ip)
            .filter(|e| e.at.elapsed() < TTL)
            .map(|e| e.name.as_str())
    }

    /// DNS 答案。不覆盖已有的 SNI 名字：同一个 IP 上 SNI 更准。
    pub fn insert_dns(&mut self, ip: IpAddr, name: String) {
        if name.is_empty() || !worth_keeping(&ip) {
            return;
        }
        if let Some(old) = self.map.get(&ip) {
            if old.from_sni && old.at.elapsed() < TTL {
                return;
            }
        }
        self.map.insert(
            ip,
            Entry {
                name,
                at: Instant::now(),
                from_sni: false,
            },
        );
        self.trim();
    }

    /// SNI。总是覆盖——它就是这个 IP 上正在被访问的那个站点。
    pub fn insert_sni(&mut self, ip: IpAddr, name: String) {
        if name.is_empty() || !worth_keeping(&ip) {
            return;
        }
        self.map.insert(
            ip,
            Entry {
                name,
                at: Instant::now(),
                from_sni: true,
            },
        );
        self.trim();
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn trim(&mut self) {
        if self.map.len() <= MAX_ENTRIES {
            return;
        }
        let ttl = TTL;
        self.map.retain(|_, e| e.at.elapsed() < ttl);
        if self.map.len() > MAX_ENTRIES {
            // 还超就只留 SNI 那几个最可能被查的
            self.map.retain(|_, e| e.from_sni);
        }
    }
}

/// 拆一个 IP 包，返回（源, 目, 协议, 源端口, 目的端口, L4 载荷）。
///
/// 用 AF_PACKET + SOCK_DGRAM 抓，链路层头已被内核剥掉，这里从 IP 头开始。
type IpPayload<'a> = (IpAddr, IpAddr, u8, u16, u16, &'a [u8]);

pub fn ip_payload(buf: &[u8]) -> Option<IpPayload<'_>> {
    let ver = buf.first()? >> 4;
    match ver {
        4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if ihl < 20 || total < ihl || buf.len() < total {
                return None;
            }
            // 分片：只看第一片，别把半个包当完整包解析
            let frag_off = ((buf[6] as usize & 0x1f) << 8) | buf[7] as usize;
            if frag_off != 0 {
                return None;
            }
            let proto = buf[9];
            let src = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
            let l4 = &buf[ihl..total];
            l4_ports(proto, l4).map(|(s, d, p)| (src, dst, proto, s, d, p))
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let plen = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let proto = buf[6];
            if buf.len() < 40 + plen {
                return None;
            }
            let mut s = [0u8; 16];
            s.copy_from_slice(&buf[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&buf[24..40]);
            let l4 = &buf[40..40 + plen];
            l4_ports(proto, l4).map(|(sp, dp, p)| {
                (
                    IpAddr::V6(Ipv6Addr::from(s)),
                    IpAddr::V6(Ipv6Addr::from(d)),
                    proto,
                    sp,
                    dp,
                    p,
                )
            })
        }
        _ => None,
    }
}

/// 从 L4 头里取端口与载荷。只认 TCP / UDP，其余（ICMP 等）里没有域名。
fn l4_ports(proto: u8, l4: &[u8]) -> Option<(u16, u16, &[u8])> {
    match proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let off = ((l4[12] >> 4) as usize) * 4;
            if off < 20 || l4.len() < off {
                return None;
            }
            Some((sport, dport, &l4[off..]))
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let len = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
            if len < 8 {
                return None;
            }
            Some((sport, dport, &l4[8..len]))
        }
        _ => None,
    }
}

/// DNS 报文里所有 A / AAAA 记录：（IP, 用户查的那个名字）。
///
/// 名字取**问题段的 QNAME**，不取回答段的 owner：CDN 站点的回答是一串 CNAME，
/// A 记录的 owner 会是链末端（实测 `slardar-bd.feishu.cn` → … → `…queniukw.com`），
/// 那个名字对「在跟谁说话」毫无帮助。
pub fn dns_names(pkt: &[u8]) -> Vec<(IpAddr, String)> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    if pkt[2] & 0x80 == 0 {
        return out; // 查询，不是响应
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    let mut qname = String::new();
    for qi in 0..qd {
        let Some((name, next)) = read_name(pkt, pos) else {
            return out;
        };
        if qi == 0 {
            qname = name;
        }
        pos = next + 4;
        if pos > pkt.len() {
            return out;
        }
    }
    for _ in 0..an {
        let Some((owner, next)) = read_name(pkt, pos) else {
            return out;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return out;
        }
        // 没有问题时（极少）退回 owner，至少比空着有信息
        let label = if qname.is_empty() {
            owner
        } else {
            qname.clone()
        };
        match rtype {
            1 if rdlen == 4 => out.push((
                IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                )),
                label,
            )),
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[pos..pos + 16]);
                out.push((IpAddr::V6(Ipv6Addr::from(b)), label));
            }
            _ => {}
        }
        pos += rdlen;
    }
    out
}

/// 读 DNS 名字，支持压缩指针（0xC0）。返回（名字, 下一个字段的位置）。
fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut jumped = false;
    let mut end = 0usize;
    let mut hops = 0u8;
    loop {
        let b = *buf.get(pos)?;
        if b == 0 {
            if !jumped {
                end = pos + 1;
            }
            return Some((out, end));
        }
        // 指针：低 6 位 + 下一字节是偏移。跳之前先把真实结束位置记下来
        if b & 0xC0 == 0xC0 {
            let lo = *buf.get(pos + 1)? as usize;
            if !jumped {
                end = pos + 2;
            }
            jumped = true;
            hops += 1;
            if hops > 8 {
                return None; // 环
            }
            pos = (((b & 0x3f) as usize) << 8) | lo;
            continue;
        }
        let len = b as usize;
        if len > 63 || pos + 1 + len > buf.len() {
            return None;
        }
        let label = std::str::from_utf8(&buf[pos + 1..pos + 1 + len]).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label);
        pos += 1 + len;
    }
}

/// 从 TCP 载荷里取 TLS ClientHello 的 SNI。
///
/// 只看 TLS 记录头（0x16 handshake）+ ClientHello，按标准结构走到 extensions 里找
/// type=0 的 server_name。包可能被 snaplen 截断（ClientHello 现在动辄 1.5 KB，
/// 里面大半是量子抗性 key share），SNI 在扩展区靠前，所以截断也能拿到。
pub fn sni_from_client_hello(p: &[u8]) -> Option<String> {
    if p.len() < 9 || p[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([p[3], p[4]]) as usize;
    let body = p.get(5..(5 + rec_len).min(p.len()))?;
    if body.first().copied()? != 0x01 {
        return None; // 只认 ClientHello
    }
    let hs_len = ((body.get(1).copied()? as usize) << 16)
        | ((body.get(2).copied()? as usize) << 8)
        | (body.get(3).copied()? as usize);
    let hs = body.get(4..(4 + hs_len).min(body.len()))?;

    let mut i = 0usize;
    i += 2; // client_version
    i += 32; // random
    let sid = *hs.get(i)? as usize;
    i += 1 + sid;
    if i + 2 > hs.len() {
        return None;
    }
    let cs = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2 + cs;
    let comp = *hs.get(i)? as usize;
    i += 1 + comp;
    if i + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2;
    let end = (i + ext_total).min(hs.len());

    while i + 4 <= end {
        let etype = u16::from_be_bytes([hs[i], hs[i + 1]]);
        let elen = u16::from_be_bytes([hs[i + 2], hs[i + 3]]) as usize;
        i += 4;
        if i + elen > hs.len() {
            return None;
        }
        if etype == 0x0000 {
            let ext = &hs[i..i + elen];
            if ext.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = (2 + list_len).min(ext.len());
            let mut j = 2usize;
            while j + 3 <= list_end {
                let ntype = ext[j];
                let nlen = u16::from_be_bytes([ext[j + 1], ext[j + 2]]) as usize;
                j += 3;
                if j + nlen > ext.len() {
                    return None;
                }
                if ntype == 0 {
                    return std::str::from_utf8(&ext[j..j + nlen])
                        .ok()
                        .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
                }
                j += nlen;
            }
            return None;
        }
        i += elen;
    }
    None
}

/// 处理一个抓到的包：DNS 响应进 DNS 表，出站 ClientHello 进 SNI 表。
pub fn observe(buf: &[u8], cache: &mut NameCache) {
    let Some((src, dst, proto, sport, dport, l4)) = ip_payload(buf) else {
        return;
    };
    match proto {
        17 => {
            // DNS 响应是从 53 端口回来的；查询包里没有答案
            if sport == 53 {
                for (ip, name) in dns_names(l4) {
                    cache.insert_dns(ip, name);
                }
            }
        }
        6 => {
            // ClientHello 是我们发出去的，所以服务器 = 目的地址
            if (dport == 443 || dport == 8443) && l4.first() == Some(&0x16) {
                if let Some(name) = sni_from_client_hello(l4) {
                    cache.insert_sni(dst, name);
                }
            }
            let _ = src;
        }
        _ => {}
    }
}

/// 起抓包线程。只有 root（CAP_NET_RAW）能成功，失败返回原因让界面如实显示。
#[cfg(target_os = "linux")]
pub fn spawn(cache: Arc<Mutex<NameCache>>) -> Result<(), String> {
    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        return Err(format!(
            "抓包 socket 建不起来（域名识别需要 root）：{}",
            std::io::Error::last_os_error()
        ));
    }
    // 半秒超时：线程不会卡在 recv 上，进程退出时能跟着一起走
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    std::thread::Builder::new()
        .name("netname".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                let n =
                    unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
                if n <= 0 {
                    continue;
                }
                if let Ok(mut c) = cache.lock() {
                    observe(&buf[..n as usize], &mut c);
                }
            }
        })
        .map_err(|e| format!("抓包线程起不来：{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实 DNS 响应：本机 systemd-resolved 对 `api.github.com` 的 A 查询答案
    /// （python3 直接发 UDP 查询取回的原始报文，不是手搓的）。
    const DNS_ANSWER: &[u8] = &[
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 0x61, 0x70,
        0x69, 0x06, 0x67, 0x69, 0x74, 0x68, 0x75, 0x62, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
        0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x04, 0x14,
        0xcd, 0xf3, 0xa8,
    ];

    /// 真实 TLS 1.3 ClientHello（python3 ssl MemoryBIO 的实际产出，server_hostname=api.github.com）。
    const CH_HEX: &str = include_str!("testdata/clienthello_tls13.hex");

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// 把 L4 载荷裹成 IPv4 + TCP/UDP 包，模拟抓包拿到的东西。
    fn wrap_v4(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let l4_len = if proto == 6 { 20 } else { 8 };
        let total = 20 + l4_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let o = 20;
        p[o..o + 2].copy_from_slice(&sport.to_be_bytes());
        p[o + 2..o + 4].copy_from_slice(&dport.to_be_bytes());
        if proto == 6 {
            p[o + 12] = 0x50; // data offset 5
        } else {
            p[o + 4..o + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        }
        p[o + l4_len..].copy_from_slice(payload);
        p
    }

    #[test]
    fn parses_real_dns_answer_with_compression() {
        let got = dns_names(DNS_ANSWER);
        assert_eq!(got.len(), 1, "一条 A 记录：{got:?}");
        assert_eq!(got[0].0, IpAddr::V4(Ipv4Addr::new(20, 205, 243, 168)));
        assert_eq!(got[0].1, "api.github.com", "名字靠压缩指针 c00c 指回问题段");
    }

    /// 真实 CNAME 链响应：`slardar-bd.feishu.cn` → bytedns1.com → cdngslb.com → queniukw.com，
    /// 17 条 A 记录的 owner 全是链末端的 CDN 名。人要的是「feishu」，不是 CDN 名。
    #[test]
    fn cname_chain_reports_the_name_that_was_asked_for() {
        let pkt = hex(include_str!("testdata/dns_cname_feishu.hex"));
        let got = dns_names(&pkt);
        assert!(
            got.len() >= 10,
            "这是 17 条 A 记录的真实响应，只解出 {} 条",
            got.len()
        );
        let names: std::collections::HashSet<&str> = got.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(
            names.len(),
            1,
            "所有 IP 都该挂同一个（被查的）名字，实际有：{names:?}"
        );
        assert_eq!(names.into_iter().next(), Some("slardar-bd.feishu.cn"));
        assert!(
            got.iter().all(|(_, n)| !n.contains("queniukw")),
            "不把 CDN 名给用户看"
        );
    }

    #[test]
    fn query_packet_has_no_answers() {
        let mut q = DNS_ANSWER.to_vec();
        q[2] &= 0x7f; // 清掉 QR 位 → 变成查询
        assert!(dns_names(&q).is_empty(), "查询包里没有 IP，别拿来当答案");
    }

    #[test]
    fn parses_sni_from_a_real_client_hello() {
        let ch = hex(CH_HEX);
        assert!(
            ch.len() > 1000,
            "真实 TLS1.3 ClientHello 带 PQ key share，就是这么大"
        );
        assert_eq!(
            sni_from_client_hello(&ch).as_deref(),
            Some("api.github.com")
        );
    }

    #[test]
    fn truncated_client_hello_still_yields_sni() {
        // 抓包 snaplen 常见 256/512：SNI 在扩展区靠前，截断也要能读出来
        let ch = hex(CH_HEX);
        let cut = &ch[..400.min(ch.len())];
        assert_eq!(
            sni_from_client_hello(cut).as_deref(),
            Some("api.github.com")
        );
        // 再狠一点，切到 SNI 之后就没了：返回 None 而不是 panic
        assert!(sni_from_client_hello(&ch[..40]).is_none());
    }

    #[test]
    fn garbage_never_panics() {
        for n in [0, 1, 5, 9, 20, 41] {
            assert!(sni_from_client_hello(&vec![0x16u8; n]).is_none(), "n={n}");
            assert!(dns_names(&vec![0xffu8; n]).is_empty(), "n={n}");
            let _ = ip_payload(&vec![0x45u8; n]);
        }
    }

    #[test]
    fn observes_dns_answer_and_tls_hello_end_to_end() {
        let mut c = NameCache::default();
        // DNS 响应：从 53 端口回来
        let pkt = wrap_v4([127, 0, 0, 53], [127, 0, 0, 1], 17, 53, 40000, DNS_ANSWER);
        observe(&pkt, &mut c);
        let ip = IpAddr::V4(Ipv4Addr::new(20, 205, 243, 168));
        assert_eq!(c.get(&ip), Some("api.github.com"), "DNS 答案要进缓存");

        // 出站 ClientHello：服务器的 IP 上记下 SNI
        let ch = hex(CH_HEX);
        let server = IpAddr::V4(Ipv4Addr::new(140, 82, 121, 5));
        let pkt = wrap_v4([192, 168, 1, 5], [140, 82, 121, 5], 6, 51000, 443, &ch);
        observe(&pkt, &mut c);
        assert_eq!(
            c.get(&server),
            Some("api.github.com"),
            "SNI 要挂在目的 IP 上"
        );
    }

    #[test]
    fn sni_wins_over_dns_and_survives_renewal() {
        let mut c = NameCache::default();
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        c.insert_dns(ip, "cdn.example.com".into());
        c.insert_sni(ip, "api.example.com".into());
        assert_eq!(c.get(&ip), Some("api.example.com"));
        // 之后又来一条 DNS 答案（同一个 IP 被别的域名解析到），不能把 SNI 顶掉
        c.insert_dns(ip, "other.example.com".into());
        assert_eq!(c.get(&ip), Some("api.example.com"), "SNI 更贴近这条连接");
        // 反过来 DNS 填的空位，SNI 可以覆盖
        let ip2 = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
        c.insert_dns(ip2, "a.example.com".into());
        c.insert_sni(ip2, "b.example.com".into());
        assert_eq!(c.get(&ip2), Some("b.example.com"));
    }

    /// loopback 不做域名归因。实测：club.skynet.club 解析到 127.0.0.1，
    /// 结果 127.0.0.1 上的每一条连接（memcached 11211、uwsgi 端口）都被标成它。
    #[test]
    fn loopback_is_never_named() {
        let mut c = NameCache::default();
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        c.insert_dns(lo, "club.skynet.club".into());
        c.insert_sni(lo, "local.example.com".into());
        assert_eq!(c.get(&lo), None, "回环上的连接只显示 IP:端口");
        assert!(c.is_empty());

        let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        c.insert_dns(lo6, "v6.local".into());
        assert_eq!(c.get(&lo6), None);

        // 局域网与公网照常记：内网服务用域名访问时，这个名字是有信息的
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        c.insert_dns(lan, "nas.local".into());
        assert_eq!(c.get(&lan), Some("nas.local"));
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = NameCache::default();
        for i in 0..(MAX_ENTRIES + 500) {
            let ip = IpAddr::V4(Ipv4Addr::from(i as u32 + 1));
            c.insert_dns(ip, format!("h{i}.example.com"));
        }
        assert!(c.len() <= MAX_ENTRIES, "缓存不能被域名撑爆：{}", c.len());
    }

    #[test]
    fn ip_header_parsing_rejects_fragments_and_short_packets() {
        let ok = wrap_v4([1, 1, 1, 1], [2, 2, 2, 2], 6, 1234, 443, b"hi");
        let (_, _, proto, sp, dp, payload) = ip_payload(&ok).unwrap();
        assert_eq!((proto, sp, dp), (6, 1234, 443));
        assert_eq!(payload, b"hi");

        let mut frag = ok.clone();
        frag[7] = 0x10; // fragment offset 非 0
        assert!(
            ip_payload(&frag).is_none(),
            "非首片没有 L4 头，别当完整包解"
        );

        assert!(ip_payload(&ok[..10]).is_none(), "截断的 IP 头");
    }
}
