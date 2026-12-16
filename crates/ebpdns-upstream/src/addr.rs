//! 上游协议枚举与地址解析（对齐 Python `config.parse_upstream_addr` / `upstream._host_port` / `_is_hostname`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{OnceLock, RwLock};

use crate::error::{UpstreamError, UpstreamResult};

/// `dot` / `doq` 已被移除时的统一错误文案。
///
/// 所有入口（`Proto::parse_str`、`parse_upstream_addr` 的 scheme/`proto_sel`、
/// 配置校验、HTTP API、前端解析）都必须复用这一句：既让用户看到**同一个**修复建议，
/// 也保证不会出现"某条路径静默降级成 udp"的分叉。
pub const REMOVED_PROTO_MSG: &str = "DoT/DoQ 上游不提供，请改用 tcp/doh/doh3";

/// 上游传输协议。只保留四种：`udp` / `tcp` / `doh` / `doh3`。
///
/// DoT（rustls over TCP）与 DoQ（QUIC bi-stream）的传输实现、配置枚举与 UI 选项
/// 已一并删除；早期配置里的 `dot`/`doq` 会在启动期被**显式拒绝**并点名上游 id
/// （不自动改写用户配置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Udp,
    Tcp,
    /// DNS over HTTPS（HTTP/1.1 over rustls）。
    Doh,
    /// DNS over HTTP/3（quinn + 手写最小 H3）。
    Doh3,
}

impl Proto {
    /// 严格解析协议字符串（大小写与前后空白不敏感）。
    ///
    /// `dot` / `doq` 返回**明确错误**[`REMOVED_PROTO_MSG`]（不返回 `None`、绝不降级）；
    /// 其它未知值返回"未知协议 + 允许枚举"。
    pub fn parse_str(s: &str) -> Result<Proto, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Proto::Udp),
            "tcp" => Ok(Proto::Tcp),
            "doh" => Ok(Proto::Doh),
            "doh3" => Ok(Proto::Doh3),
            "dot" | "doq" => Err(REMOVED_PROTO_MSG.to_string()),
            other => Err(format!(
                "未知上游协议 {other:?}（允许: udp | tcp | doh | doh3）"
            )),
        }
    }

    /// 小写名。
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
            Proto::Doh => "doh",
            Proto::Doh3 => "doh3",
        }
    }

    /// 该协议是否为加密传输（连接池 / bootstrap 预热对象）。对齐 Python bootstrap_resolve_all。
    pub fn is_encrypted(self) -> bool {
        matches!(self, Proto::Doh | Proto::Doh3)
    }

    /// 默认端口：对齐 Python `UP_PORT_DEFAULT`。
    pub fn default_port(self) -> u16 {
        match self {
            Proto::Udp | Proto::Tcp => 53,
            Proto::Doh | Proto::Doh3 => 443,
        }
    }
}

/// 把上游配置里的 `url` 字段规范化为 HTTP request-target / H3 `:path`。
///
/// 配置语义（对齐 Python `up["url"]`）是**路径**，例如 `/dns-query`。这里同时容忍
/// 三种既有形态，任何一种都不得让完整 URL 泄漏到请求行：
/// - 空串：加密协议（DoH/DoH3）默认 `/dns-query`；纯 udp/tcp 返回空串（不带路径）；
/// - 路径形态：`/dns-query`、`dns-query`；
/// - 完整 URL 形态：`https://dns.alidns.com:443/dns-query` → 取 authority 之后的路径。
///
/// 缺陷背景（真实服务器回归发现）：`ebpdns-resolver::production::upcfg_to_runtime`
/// 曾把该字段写成 `format!("https://{host}:{port}/dns-query")` 整串，而 DoH 的
/// `POST {path} HTTP/1.1` 与 DoH3 的 `:path` 都直接使用它 → 请求行变成
/// `POST /https://dns.alidns.com:443/dns-query HTTP/1.1`，真实服务器一律 404 /
/// H3 协议错误，导致**所有 DoH/DoH3 上游 100% 失败**（未修前实测 alidoh 0/16、
/// alidoh3 0/4；同主机 curl 直连同一服务器 200 OK）。
pub fn request_path(raw: &str, encrypted: bool) -> String {
    // 明文协议（udp/tcp）没有 HTTP 请求路径：一律空串。
    // 这个判断必须在下面任何"补前导斜杠/剥 scheme"逻辑之前——否则配置里存在
    // `url` 的明文上游会拿到一个并不存在的 request-target（回归：up("udp","/dns-query")）。
    if !encrypted {
        return String::new();
    }
    let raw = raw.trim();
    if raw.is_empty() {
        return "/dns-query".to_string();
    }
    // 完整 URL：剥掉 scheme + authority，只保留路径（含 query）。
    let after_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"));
    if let Some(rest) = after_scheme {
        return match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/dns-query".to_string(),
        };
    }
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    }
}

/// 上游主机字符集白名单，对齐 Python `_UPSTREAM_HOST_CHARS`。
const HOST_CHARS: &[char] = &[
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
    't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L',
    'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4',
    '5', '6', '7', '8', '9', '.', '-', '_', ':', '[', ']',
];

fn host_char_ok(c: char) -> bool {
    HOST_CHARS.contains(&c)
}

/// 判断字符串是否为 hostname（非 IP 地址）。
///
/// 对齐 Python `_is_hostname`：能解析成 IPv4/IPv6（剥离 `%scope`）即非 hostname；
/// 否则要求非空且不以 `[` 开头。
pub fn is_hostname(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    // IPv4?
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    // IPv6（剥离 %scope）?
    let core = match s.split_once('%') {
        Some((v6, _)) => v6,
        None => s,
    };
    if core.parse::<std::net::Ipv6Addr>().is_ok() {
        return false;
    }
    !s.starts_with('[')
}

/// 判断字符串是否为 IPv6 地址（对齐 Python `_is_v6`，剥离 `%scope`）。
pub fn is_v6(s: &str) -> bool {
    let core = match s.split_once('%') {
        Some((v6, _)) => v6,
        None => s,
    };
    core.parse::<std::net::Ipv6Addr>().is_ok()
}

/// 解析上游 addr/port，对齐 Python `upstream._host_port`（upstream.py:594-603）。
///
/// 逐条对应 Python：
/// ```python
/// port = int(up.get("port") or 53)
/// if addr.startswith("["):
///     idx = addr.find("]")
///     return addr[1:idx], port # 裸 [v6] 形态 + 配置端口
/// return addr, port
/// ```
/// - `[v6...]` 前缀 → 取方括号内内容作 host（`"].find" == -1` 时 Python 的
///   `addr[1:-1]` 会截掉首尾字符，属畸形输入的既有行为；Rust 侧对未闭合括号
///   保守返回原文，避免产出被悄悄截断的主机名）；
/// - `port_override` 为 None → 协议默认端口（`or 53` 的等价物；本函数用协议
///   默认端口而非硬编码 53，与 `Proto::default_port` 口径一致）。
///
/// **已知有意分叉**Python 此函数**不**解析 addr 内嵌的 `host:port`
/// （`up.get("port")` 才带端口）；Rust 额外支持内嵌 `host:port`，使
/// `host_port("1.1.1.1:5353", None, Udp)` 得到 5353。二者在
/// `parse_upstream_addr` 的调用链上等价（配置层已把内嵌端口切出并写入 `port`），
/// 但直接调用本函数时行为不同，故在此显式记录。
pub fn host_port(addr: &str, port_override: Option<u16>, proto: Proto) -> (String, u16) {
    let port = port_override.unwrap_or_else(|| proto.default_port());
    let trimmed = addr.trim();
    if let Some(inner) = trimmed.strip_prefix('[') {
        if let Some(close) = inner.find(']') {
            // Python 只取括号内内容并原样返回配置端口（即便其后还有 `:port`）。
            return (inner[..close].to_string(), port);
        }
    }
    // 内嵌 `host:port`：裸 IPv6（冒号 > 1）不切，避免把 `::1` 切成 host `::` + port 1。
    if trimmed.matches(':').count() == 1 {
        if let Some((h, p)) = trimmed.rsplit_once(':') {
            if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(v) = p.parse::<u16>() {
                    return (h.to_string(), v);
                }
            }
        }
    }
    (trimmed.to_string(), port)
}

/// 解析后的上游地址（对齐 Python `parse_upstream_addr` 返回的 dict）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddr {
    pub proto: Proto,
    pub host: String,
    pub port: u16,
    /// DoH/DoH3 的 URL 路径（其余协议为空串）。
    pub url: String,
}

fn is_dohish(proto: Proto) -> bool {
    matches!(proto, Proto::Doh | Proto::Doh3)
}

/// 从完整地址串自动识别协议/地址/端口/路径，对齐 Python `parse_upstream_addr`。
///
/// `proto_sel`：无 scheme 前缀时强制指定协议（`None` 或 `"auto"` 视为 udp）。
/// 无法识别返回 `Err`（Python 返回 None）。
pub fn parse_upstream_addr(raw: &str, proto_sel: Option<&str>) -> UpstreamResult<ParsedAddr> {
    fn bad(msg: &str) -> UpstreamError {
        UpstreamError::InvalidAddr(msg.to_string())
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(bad("empty upstream address"));
    }

    let mut proto: Option<Proto> = None;
    let mut rest: &str = s;
    let mut url = String::new();
    let mut http_plain = false;

    // 识别 scheme：首个 ":" 后紧跟 "//"。
    if let Some(colon) = s.find(':') {
        let after = &s[colon + 1..];
        if let Some(rest_) = after.strip_prefix("//") {
            let scheme = &s[..colon];
            rest = rest_;
            match scheme.to_ascii_lowercase().as_str() {
                "https" => {
                    proto = Some(Proto::Doh);
                    url = "/dns-query".to_string();
                }
                "http" => {
                    proto = Some(Proto::Doh);
                    url = "/dns-query".to_string();
                    http_plain = true;
                }
                // 不提供协议的 scheme 必须显式报错，
                // 不能落进"unknown scheme"这类含糊文案、更不能被当作 udp 处理。
                "tls" | "dot" | "quic" | "doq" => return Err(bad(REMOVED_PROTO_MSG)),
                "udp" => proto = Some(Proto::Udp),
                "tcp" => proto = Some(Proto::Tcp),
                "doh" => {
                    proto = Some(Proto::Doh);
                    url = "/dns-query".to_string();
                }
                "doh3" => {
                    proto = Some(Proto::Doh3);
                    url = "/dns-query".to_string();
                }
                "http3" | "h3" => {
                    proto = Some(Proto::Doh3);
                    url = "/dns-query".to_string();
                }
                _ => return Err(bad("unknown scheme")),
            }
        }
    }

    let proto = match proto {
        Some(p) => p,
        None => match proto_sel {
            Some(sel) if sel != "auto" => match Proto::parse_str(sel) {
                Ok(p) => {
                    if is_dohish(p) {
                        url = "/dns-query".to_string();
                    }
                    p
                }
                Err(e) => return Err(bad(&e)),
            },
            _ => Proto::Udp,
        },
    };

    let mut host = rest.to_string();
    let mut port = proto.default_port();
    if http_plain {
        port = 80;
    }

    // 路径切分（仅 dohish 协议）。
    if let Some(slash) = host.find('/') {
        let p = &host[slash..];
        if is_dohish(proto) {
            url = if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            };
        }
        host.truncate(slash);
    }

    // 端口切分：与 Python `config.parse_upstream_addr` 的三类 host 分支**逐条等价**
    // （config.py:291-327）。三类判据与被拒形态：
    //
    // 1) `[v6]` / `[v6]:port`（config.py:299-322）
    // - `[]` 或 `[` 无右括号 → 拒绝（Python `_rb <= 1` ⇔ Rust `rb == 0`，
    // 其中 `rb` 是 `inner` 内下标，故 `inner` 下标 0 ⇒ `host` 下标 1）；
    // - 右括号后为空 → 裸 `[v6]`，保留默认端口；
    // - 右括号后 `:` + **全 ASCII 数字**且非空 → 切端口；
    // - 右括号后以 `:` 开头但后缀空/非纯数字（`[::1]:` / `[::1]:53a`）→ 拒绝；
    // - 右括号后非空且不以 `:` 开头（`[::1]abc`）→ 拒绝。
    // 对齐点：`isdigit()` 只接受 ASCII 数字（Rust `is_ascii_digit`）；
    // 已知分叉：Python `"[::1]:١٢"`（阿拉伯-印度数字）解析成 port=12，
    // Rust 拒绝——该输入在配置落库前已被端口范围校验与 ASCII host 白名单拦截，
    // 不改变任何可落库配置的结果（见本文件测试注释）。
    // 2) 裸 IPv6（冒号数 > 1，如 `::1` / `2001:db8::1`）→ 整体作 host，用默认端口。
    // 否则 `rfind(':')` 会把 `::1` 的末段 `1` 误切为 port。对齐 config.py:323。
    // 3) 普通 host：`host:port` 切端口；`host:` / `host:abc` 不切 → 落入下方
    // "残留单冒号"拒绝。对齐 config.py:325 + :341 + :348。
    if let Some(inner) = host.strip_prefix('[') {
        // [v6] / [v6]:port
        let rb = match inner.find(']') {
            Some(i) => i,
            None => return Err(bad("unterminated ipv6 literal")),
        };
        // 方括号之间至少 1 个字符（"[]" / "[" 拒绝）。
        if rb == 0 {
            return Err(bad("empty ipv6 literal"));
        }
        let after = &inner[rb + 1..];
        if !after.is_empty() {
            if let Some(num) = after.strip_prefix(':') {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    port = num.parse().map_err(|_| bad("bad port"))?;
                } else {
                    // Python 显式拒绝 `[v6]:` 与 `[v6]:53a`（config.py:315-319）。
                    return Err(bad("garbage after [v6]:"));
                }
            } else {
                // Python 显式拒绝 `[v6]abc`（config.py:320-322）。
                return Err(bad("garbage after [v6]"));
            }
        }
        // 有意与 Python 的**存储形态**分叉：Python `parse_upstream_addr` 保留方括号
        // （`host = host[:_rb + 1]` ⇒ `"[::1]"`），而这里剥离为裸 `::1`。原因：
        // `UpstreamConfig.host` 的既有契约就是"已剥离 `[`"（config.rs:12），
        // 下游 `tcp::resolve_target` / `udp::resolve_udp_addrs` / `doh::connect_doh`
        // / `quic` 均依赖该形态（带方括号会让 `IpAddr::parse` 与 `getaddrinfo` 双失败）。
        // Python 侧之所以能在配置里存 `[::1]`，是因为它每次使用时都经
        // `upstream._host_port()` 再剥一次方括号——Rust 把这次剥离提前到解析期，
        // 端到端的**连接目标**完全一致。此分叉已在 upstream_tests.rs 中显式固化。
        host = inner[..rb].to_string();
    } else if host.matches(':').count() <= 1 {
        if let Some(colon) = host.rfind(':') {
            if colon > 0 {
                let tail = &host[colon + 1..];
                // Python `host[colon+1:].isdigit()`：空串为假（不切端口）；
                // `str.isdigit()` 对非 ASCII 数字为真但 `int()` 也能解析，
                // Rust 侧恒用 ASCII 数字，二者对非 ASCII 输入都落入下方拒绝。
                if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                    port = tail.parse().map_err(|_| bad("bad port"))?;
                    host.truncate(colon);
                }
            }
        }
    }

    if host.is_empty() {
        return Err(bad("empty host"));
    }
    if host.len() > 253 {
        return Err(bad("host too long"));
    }
    if !host.chars().all(host_char_ok) {
        return Err(bad("host contains illegal characters"));
    }
    if host.starts_with('[') && host.ends_with(':') {
        return Err(bad("trailing colon after bracketed ipv6"));
    }
    // 切分后仍残留单冒号（如 "example.com:" / "host:abc"）→ 畸形。
    // （对齐 Python config.py:348 `if host.count(":") == 1: return None`。）
    if host.matches(':').count() == 1 {
        return Err(bad("single residual colon in host"));
    }
    // 端口范围校验：Python 在 :352 拒绝 `not (1 <= port <= 65535)`。此处的 1..=65535
    // 与之一致；因 `port` 是 u16，`>65535` 在上方 `parse::<u16>()` 已经失败，
    // 真正生效的只有下界（`host:0` / `[::1]:0` → 拒绝，对齐 Python）。
    if !(1..=65535).contains(&port) {
        return Err(bad("port out of range"));
    }

    if is_dohish(proto) {
        if url.is_empty() {
            url = "/dns-query".to_string();
        } else if !url.starts_with('/') {
            url = format!("/{url}");
        }
    } else {
        url = String::new();
    }

    Ok(ParsedAddr {
        proto,
        host,
        port,
        url,
    })
}

/// 判断解析出的 IP 是否为私有/保留/环回/链路本地/组播/未指定地址（防 rebinding）。
///
/// 对齐 Python `resolver._is_private_ip`：非 IP（域名）返回 false 不拦截。
pub fn is_private_ip(ip_str: &str) -> bool {
    match ip_str.parse::<IpAddr>() {
        Ok(ip) => match ip {
            IpAddr::V4(v) => is_private_v4(v),
            IpAddr::V6(v) => is_private_v6(&v),
        },
        Err(_) => false,
    }
}

/// 订阅/握手阶段更宽的非全球单播判定：在 `is_private_ip` 基础上再拒 CGNAT 100.64.0.0/10。
///
/// 答案 rebind 过滤仍用 `is_private_ip`（Python 对答案路径放行 100.64）；仅订阅 guard 用本谓词。
pub fn is_non_global_for_subscription(ip_str: &str) -> bool {
    ip_str
        .parse::<IpAddr>()
        .map(is_non_global_ip)
        .unwrap_or(false)
}

/// 连接层判据 —— 单个已解析 IP 是否**不可**作为公网上游。
///
/// 与订阅路径同源：loopback / link-local / RFC1918 / ULA / 组播 / 保留 / 未指定 /
/// CGNAT 100.64/10 以及内嵌 IPv4 的 v6 形态全部命中。
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => is_non_global_v4(v),
        IpAddr::V6(v) => is_non_global_v6(v),
    }
}

/// v4 非全球单播判定（与订阅路径逐条同源：私网/环回/链路本地/组播/广播/未指定/
/// 文档段/0.0.0.0/8/CGNAT/192.0.0/24/192.88.99/24/198.18/15/240/4）。
fn is_non_global_v4(v: std::net::Ipv4Addr) -> bool {
    if v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_broadcast()
        || v.is_multicast()
        || v.is_unspecified()
        || v.is_documentation()
    {
        return true;
    }
    let o = v.octets();
    match o[0] {
        0 => true,                       // 0.0.0.0/8 "this network"
        100 => (o[1] & 0xC0) == 0x40,    // 100.64/10 CGNAT
        192 => o[1] == 0 || o[1] == 88,  // 192.0.0/24 / 192.88.99/24
        198 => o[1] == 18 || o[1] == 19, // 198.18.0.0/15
        240..=255 => true,               // 240/4 reserved
        _ => false,
    }
}

/// 自定义 NAT64 前缀的**条数上限**。
///
/// 上限把"配置膨胀 ⇒ 每个 IP 判定线性扫描"的风险封死；同时保证 `/api/config` 的
/// 数组不会变成无界输入。WKP（`64:ff9b::/96`）始终生效、且**不占**这 16 条名额。
pub const NAT64_MAX_CUSTOM_PREFIXES: usize = 16;

/// 一条预编译的 NAT64 前缀（RFC 6052 §2.2 的六种长度）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Nat64Prefix {
    /// 主机位已清零的网段（`bits & host_mask == 0`）。
    net: u128,
    /// 前缀长度：`32 / 40 / 48 / 56 / 64 / 96`。
    plen: u8,
}

impl Nat64Prefix {
    /// 主机位掩码（低 `128 - plen` 位）。
    fn host_mask(&self) -> u128 {
        (1u128 << (128 - self.plen as u32)) - 1
    }

    /// 该地址是否落在本前缀内。
    fn matches(&self, bits: u128) -> bool {
        bits & !self.host_mask() == self.net
    }

    /// 两个前缀是否重叠（较短前缀包含较长前缀，或完全相等）。
    ///
    /// 支持的长度都 ≥32 ⇒ `128 - plen` 的移位恒 < 128，不会溢出。
    fn overlaps(&self, other: &Self) -> bool {
        let plen = self.plen.min(other.plen) as u32;
        let mask = !((1u128 << (128 - plen)) - 1);
        (self.net & mask) == (other.net & mask)
    }

    /// 按 RFC 6052 §2.2 的嵌入位置取出内嵌 IPv4（RFC 的 bit 编号从**最高位**开始，
    /// 因此 bit `n` 对应 `bits >> (128 - n)`）。
    ///
    /// 注意：`u`（bit 64..72）在 RFC 里"必须为 0"，但这里**不校验**它 —— 判据按
    /// 前缀**从严**处理：只要落在已声明的 NAT64 前缀内，就按内嵌 v4 判私网，
    /// 避免"把 u 位改成非 0"绕过私网拒绝。
    fn embedded_v4(&self, bits: u128) -> Ipv4Addr {
        let v4: u32 = match self.plen {
            // IPv4 在 bit 32..64。
            32 => ((bits >> 64) & 0xffff_ffff) as u32,
            // IPv4(24) 在 bit 40..64；IPv4(8) 在 bit 72..80。
            40 => ((((bits >> 64) & 0x00ff_ffff) << 8) | ((bits >> 48) & 0xff)) as u32,
            // IPv4(16) 在 bit 48..64；IPv4(16) 在 bit 72..88。
            48 => ((((bits >> 64) & 0xffff) << 16) | ((bits >> 40) & 0xffff)) as u32,
            // IPv4(8) 在 bit 56..64；IPv4(24) 在 bit 72..96。
            56 => ((((bits >> 64) & 0xff) << 24) | ((bits >> 32) & 0xff_ffff)) as u32,
            // IPv4 在 bit 72..104。
            64 => ((bits >> 24) & 0xffff_ffff) as u32,
            // 96（以及防御性的其它值）：IPv4 在 bit 96..128。
            _ => (bits & 0xffff_ffff) as u32,
        };
        Ipv4Addr::from(v4)
    }
}

/// 预编译的 NAT64 表 = 条目 + **首 16 位索引**。
///
/// 所有受支持的前缀长度都 ≥ 32 ⇒ 地址高 16 位**一定**属于前缀，因此用高 16 位做
/// 索引即可 O(1) 定位到候选条目（通常 1 条），不再对每个 IP 线性扫描整张表。
/// 条数上限 [`NAT64_MAX_CUSTOM_PREFIXES`] 进一步把最坏情况钉死。
#[derive(Debug, Default, Clone)]
struct Nat64Table {
    prefixes: Vec<Nat64Prefix>,
    index: std::collections::HashMap<u16, Vec<u8>>,
}

impl Nat64Table {
    fn build(prefixes: Vec<Nat64Prefix>) -> Self {
        let mut index: std::collections::HashMap<u16, Vec<u8>> =
            std::collections::HashMap::with_capacity(prefixes.len());
        for (i, p) in prefixes.iter().enumerate() {
            index
                .entry((p.net >> 112) as u16)
                .or_default()
                .push(i as u8);
        }
        Self { prefixes, index }
    }

    /// 返回命中的前缀（已按高 16 位预筛）。
    ///
    /// 取**最长前缀匹配**（`max_by_key(plen)`），不再取桶内首个。
    ///  `parse_nat64_prefixes` 未拒绝重叠配置 ⇒ 同一地址可能同时命中 `/64` 与
    /// `/96`，首个匹配会让"内嵌 v4"取决于配置顺序（公/私网判据可能相反）。同时做
    /// ① 配置期拒绝重叠（见 `parse_nat64_prefixes`）与 ② 运行期最长匹配兜底。
    fn find(&self, bits: u128) -> Option<Nat64Prefix> {
        let idxs = self.index.get(&((bits >> 112) as u16))?;
        idxs.iter()
            .map(|&i| self.prefixes[i as usize])
            .filter(|p| p.matches(bits))
            .max_by_key(|p| p.plen)
    }
}

static NAT64_TABLE: OnceLock<RwLock<Nat64Table>> = OnceLock::new();

/// `64:ff9b::/96` 的高 96 位（默认 always-on 的 well-known prefix）。
const NAT64_WKP_HI96: u128 = 0x0064_ff9b_0000_0000_0000_0000u128;

fn nat64_table_cell() -> &'static RwLock<Nat64Table> {
    NAT64_TABLE.get_or_init(|| RwLock::new(Nat64Table::default()))
}

/// 校验自定义 NAT64 前缀列表（**纯函数**，不改变进程状态）。
pub fn validate_nat64_prefixes(prefixes: &[String]) -> Result<(), String> {
    parse_nat64_prefixes(prefixes).map(|_| ())
}

/// 把 `IPv6/<len>` 文本解析成预编译表；非法输入返回可直接展示的错误文案。
///
/// 支持 RFC 6052 的 `/32`、`/40`、`/48`、`/56`、`/64`、`/96`；**主机位必须为 0**。
/// `64:ff9b::/96`（WKP）始终生效：即使显式写进列表也只做去重、不占自定义名额。
fn parse_nat64_prefixes(prefixes: &[String]) -> Result<Nat64Table, String> {
    let mut out: Vec<Nat64Prefix> = Vec::new();
    for raw in prefixes {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let (net_part, len_part) = s.rsplit_once('/').ok_or_else(|| {
            format!(
                "`nat64_prefixes` 的 {raw:?} 不是 CIDR（示例 \"64:ff9b::/96\" / \"2a00:64::/64\"）"
            )
        })?;
        let net: Ipv6Addr = net_part
            .trim()
            .parse()
            .map_err(|_| format!("`nat64_prefixes` 的 {raw:?} 前缀不是合法 IPv6 地址"))?;
        let plen: u8 = len_part
            .trim()
            .parse()
            .map_err(|_| format!("`nat64_prefixes` 的 {raw:?} 前缀长度不是整数"))?;
        if !matches!(plen, 32 | 40 | 48 | 56 | 64 | 96) {
            return Err(format!(
                "`nat64_prefixes` 的 {raw:?} 前缀长度 {plen} 不受支持：RFC 6052 只定义 \
                 /32、/40、/48、/56、/64、/96（不同长度的内嵌位置不同，拒绝以免误判）"
            ));
        }
        let bits = u128::from(net);
        let host_mask = (1u128 << (128 - plen as u32)) - 1;
        if bits & host_mask != 0 {
            return Err(format!(
                "`nat64_prefixes` 的 {raw:?} 主机位非零：/{plen} 前缀的低 {} 位必须为 0",
                128 - plen as u32
            ));
        }
        // WKP 始终生效 ⇒ 显式列出时只去重，不占自定义名额。
        if plen == 96 && (bits >> 32) == NAT64_WKP_HI96 {
            continue;
        }
        let p = Nat64Prefix { net: bits, plen };
        if out.contains(&p) {
            continue; // 重复项去重（同一前缀只保留一条；`GET → PUT` 幂等）。
        }
        // 拒绝重叠前缀 —— 同一地址同时落入两个前缀时，内嵌 IPv4 的
        // 提取位置不同（`/64` 取 bit72..104，`/96` 取低 32 位）⇒ 公/私网判据可能相反。
        // 显式拒绝（配置写错必须让运维看到），而不是按配置顺序取第一个。
        let wkp = Nat64Prefix {
            net: NAT64_WKP_HI96 << 32,
            plen: 96,
        };
        if p.overlaps(&wkp) {
            return Err(format!(
                "`nat64_prefixes` 的 {raw:?} 与始终生效的 WKP `64:ff9b::/96` 重叠：\
                 同一地址会同时命中两个前缀（内嵌 IPv4 位置不同）⇒ 拒绝歧义配置；\
                 请改用不包含 `64:ff9b::/96` 的独立前缀"
            ));
        }
        if let Some(q) = out.iter().find(|q| p.overlaps(q)) {
            return Err(format!(
                "`nat64_prefixes` 的 {raw:?} 与已声明的前缀 {}/{} 重叠：\
                 同一地址会同时命中两个前缀（内嵌 IPv4 位置不同）⇒ 拒绝歧义配置；\
                 请合并/删除其中一个前缀",
                Ipv6Addr::from(q.net),
                q.plen
            ));
        }
        if out.len() >= NAT64_MAX_CUSTOM_PREFIXES {
            return Err(format!(
                "`nat64_prefixes` 最多 {NAT64_MAX_CUSTOM_PREFIXES} 条自定义前缀（不含始终生效的 \
                 WKP 64:ff9b::/96）：拒绝无上限列表（每次 IP 判定都会付出代价）"
            ));
        }
        out.push(p);
    }
    Ok(Nat64Table::build(out))
}

/// 设置自定义 NAT64 前缀（启动 / 热重载 / `check-config` 共用）。
///
/// 只接受 RFC 6052 的 `/32 /40 /48 /56 /64 /96` 且主机位必须为 0；其它长度显式拒绝
/// 而不是猜（fail-closed：宁可让运维看到错误，也不静默把某个前缀当公网放行）。
/// 最多 [`NAT64_MAX_CUSTOM_PREFIXES`] 条。空列表 = 清空自定义（仅 WKP）。
pub fn set_nat64_prefixes(prefixes: &[String]) -> Result<(), String> {
    let out = parse_nat64_prefixes(prefixes)?;
    let mut w = nat64_table_cell()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *w = out;
    Ok(())
}

/// **当前生效**的 NAT64 前缀（WKP 在前，随后是自定义项，按配置顺序）。
///
/// GET `/api/config.nat64_prefixes` 用本函数返回**完整生效集合**
/// （而不是"仅自定义追加项"），避免"列表里没有 WKP 但它始终生效"的误读；
/// 把本函数的返回值原样 PUT 回去是幂等的（WKP 被去重、不占名额）。
pub fn nat64_prefixes() -> Vec<String> {
    let cell = nat64_table_cell().read().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::with_capacity(cell.prefixes.len() + 1);
    out.push("64:ff9b::/96".to_string());
    out.extend(
        cell.prefixes
            .iter()
            .map(|p| format!("{}/{}", Ipv6Addr::from(p.net), p.plen)),
    );
    out
}

/// 按 well-known + 自定义前缀（任意 RFC 6052 长度）提取内嵌 IPv4。
///
/// 返回 `None` = 该 v6 地址不属于任何已声明 NAT64 前缀（交回原有判据）。
fn nat64_embedded_v4(v: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = u128::from(v);
    if bits >> 32 == NAT64_WKP_HI96 {
        return Some(Ipv4Addr::from(bits as u32));
    }
    let cell = nat64_table_cell().read().unwrap_or_else(|e| e.into_inner());
    cell.find(bits).map(|p| p.embedded_v4(bits))
}

/// v6 非全球单播判定（与订阅路径逐条同源：IPv4-mapped/compatible、loopback、unspecified、
/// multicast、ULA、link-local，以及 **2000::/3 之外一律拒绝**）。
///
/// IPv6 过渡地址不再"整段拒绝"，改为**提取内嵌 IPv4 后按 v4 判据**
/// （否则 IPv6-only / DNS64 环境里的公网上游会被全部误杀）：
/// - `64:ff9b::/96`（NAT64 well-known prefix）→ 取低 32 位为 IPv4；`64:ff9b:1::/48`
///   等 **非 /96**形态仍是本地保留段，照早期拒绝；
/// - `2002::/16`（6to4）→ 取 16..48 位为站点 IPv4；
/// - `2001::/32`（Teredo）→ server IPv4 = 第 32..64 位，client IPv4 = 低 32 位按
///   RFC 4380 **取反**；任一非全球单播即拒绝。
///
/// `nat64_prefixes` 声明的自定义前缀
/// （RFC 6052 `/32 /40 /48 /56 /64 /96`）与 WKP 同判据。
///
/// 纯 v6 文档段 / 基准段 / discard / ULA 等仍整段拒绝。
fn is_non_global_v6(v: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = v.to_ipv4_mapped().or_else(|| v.to_ipv4()) {
        return is_non_global_v4(v4) || v4.is_unspecified() || v4.is_loopback();
    }
    // NAT64（well-known + 自定义 /96）→ 内嵌 v4 判据。
    if let Some(v4) = nat64_embedded_v4(v) {
        return is_non_global_v4(v4);
    }
    if v.is_loopback()
        || v.is_unspecified()
        || v.is_multicast()
        || v.is_unique_local()
        || v.is_unicast_link_local()
    {
        return true;
    }
    let s = v.segments();
    // NAT64 64:ff9b::/96：内嵌 IPv4 = 低 32 位，按 v4 判据。
    if s[0] == 0x0064 && s[1] == 0xff9b {
        if s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
            return is_non_global_v4(embedded_v4(s[6], s[7]));
        }
        // 64:ff9b:1::/48（local-use）等非 /96 形态不含可直接映射的全球 v4。
        return true;
    }
    // Teredo 2001::/32：server v4 在 32..64 位；client v4 在低 32 位且按 RFC 4380 取反。
    if s[0] == 0x2001 && s[1] == 0 {
        let server = embedded_v4(s[2], s[3]);
        let client = Ipv4Addr::from(!u32::from_be_bytes([
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ]));
        return is_non_global_v4(server) || is_non_global_v4(client);
    }
    // 6to4 2002::/16：内嵌 IPv4 = 16..48 位（s[1] / s[2]）。
    if s[0] == 0x2002 {
        return is_non_global_v4(embedded_v4(s[1], s[2]));
    }
    if (s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0002)) // doc / benchmark
        || (s[0] == 0x0100 && s[1] == 0)
    // discard 100::/64
    {
        return true;
    }
    (s[0] & 0xE000) != 0x2000
}

/// 两个 16 位段 → 内嵌 IPv4（高位在前）。
fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

/// 「解析全部 IP，任一非全球单播且未 allow_private ⇒ 拒绝」的纯判据。
///
/// 连接层在**唯一一次解析**之后调用本函数；通过后只使用这批 IP 建连，不再二次解析。
pub fn resolved_ips_allowed(ips: &[IpAddr], allow_private_ip: bool) -> bool {
    if ips.is_empty() {
        return false; // 空解析结果绝不放行（fail-closed）。
    }
    allow_private_ip || !ips.iter().any(|ip| is_non_global_ip(*ip))
}

/// IP 字面量上游的连接层校验（`allow_private_ip=false` 时拒绝内网）。
pub fn literal_ip_allowed(host: &str, allow_private_ip: bool) -> Option<IpAddr> {
    let ip = host
        .trim()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()?;
    if !allow_private_ip && is_non_global_ip(ip) {
        return None;
    }
    Some(ip)
}

/// IPv4 私网/环回/链路本地/组播/保留/未指定/特殊文档段统一判定。
///
/// 对齐 Python `ipaddress` 的 `is_private|is_loopback|is_link_local|is_multicast|is_reserved|is_unspecified`。
fn is_private_v4(v: std::net::Ipv4Addr) -> bool {
    v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_multicast()
        || is_v4_reserved(v)
        || v.is_unspecified()
        || is_v4_special(v)
}

/// IPv4 保留段（240.0.0.0/4，即 240-255），对齐 Python `ipaddress.is_reserved`。
fn is_v4_reserved(v: std::net::Ipv4Addr) -> bool {
    v.octets()[0] >= 240
}

/// IPv4 其余 Python 视为 private/reserved 的特殊段（Rust std 未覆盖）。
fn is_v4_special(v: std::net::Ipv4Addr) -> bool {
    let o = v.octets();
    // 0.0.0.0/8 "this network"
    o[0] == 0
 // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
 // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
 // 198.18.0.0/15 benchmarking (198.18-198.19)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
 // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
 // 203.0.113.0/24 TEST-NET-3
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

fn is_private_v6(v: &std::net::Ipv6Addr) -> bool {
    let s = v.segments();
    // v6 原生/保留段：loopback/unspecified/multicast/ULA/link-local/documentation/
    // Teredo/benchmarking/discard/NAT64/6to4 整段保留。
    if v.is_loopback()
        || v.is_unspecified()
        || v.is_multicast()
        || (s[0] & 0xFE00) == 0xFC00 // unique local (fc00::/7)
        || (s[0] & 0xFFC0) == 0xFE80 // link-local fe80::/10
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
        || (s[0] == 0x2001 && s[1] == 0) // Teredo 2001::/32
        || (s[0] == 0x2001 && s[1] == 0x0002) // benchmarking 2001:2::/48
        || (s[0] == 0x0100 && s[1] == 0) // discard prefix 100::/64
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 64:ff9b::/32 整段 reserved
        || s[0] == 0x2002
    // 6to4 2002::/16 整段 reserved
    {
        return true;
    }
    // IPv4-mapped ::ffff:a.b.c.d（to_ipv4_mapped 仅命中 ::ffff:0:0/96）。
    if let Some(v4) = v.to_ipv4_mapped() {
        return is_private_v4(v4);
    }
    // IPv4-compatible ::/96（::a.b.c.d；::/::1 已被原生 loopback/unspecified 接住）：
    // Python 按 is_reserved 整段拒，不委托内嵌 v4 判定（::8.8.8.8 也拒）。
    s[..6] == [0, 0, 0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NAT64 表是**进程级**状态 —— 所有会改写它的单测必须共用同一把锁
    static NAT64_TABLE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 期望值取自 `python -c "from ebpdns.config import parse_upstream_addr"` 的实测
    /// 输出（v 权威参考实现），逐条固化三类 host 分支的矩阵。
    ///
    /// 已知**唯一**有意分叉：Python 对 `[v6]` / `[v6]:port` 保留方括号
    /// （`addr` 字段为 `"[::1]"`），Rust 交付裸 `::1`（见 `parse_upstream_addr` 内注释）。
    #[test]
    fn three_branch_matrix_matches_python() {
        // ---- 分支 1: [v6] / [v6]:port ----
        assert_eq!(
            parse_upstream_addr("[::1]", Some("udp")).unwrap().host,
            "::1"
        );
        assert_eq!(parse_upstream_addr("[::1]", Some("udp")).unwrap().port, 53);
        let p = parse_upstream_addr("[::1]:5300", Some("tcp")).unwrap();
        assert_eq!(p.host, "::1", "裸 v6 主机（Python 存 [::1]，交付层剥括号）");
        assert_eq!(p.port, 5300);
        let p = parse_upstream_addr("[2001:db8::1]:8853", None).unwrap();
        assert_eq!(p.host, "2001:db8::1");
        assert_eq!(p.port, 8853);
        assert_eq!(p.proto, Proto::Udp, "无 scheme + proto_sel=None → udp");
        // 空括号 / 无右括号 → 拒绝（Python `_rb <= 1`）。
        assert!(parse_upstream_addr("[]:80", None).is_err());
        assert!(parse_upstream_addr("[]", None).is_err());
        assert!(parse_upstream_addr("[::1", None).is_err());
        // 右括号后畸形后缀 → 拒绝（Python config.py:315-322 显式拒绝）。
        assert!(
            parse_upstream_addr("[::1]:", None).is_err(),
            "[v6]: 必须拒绝"
        );
        assert!(parse_upstream_addr("[::1]:53a", None).is_err());
        assert!(parse_upstream_addr("[::1]:abc", None).is_err());
        assert!(parse_upstream_addr("[::1]abc", None).is_err());
        // 端口边界：0 与 >65535 拒绝（Python :352 的 1..=65535）。
        assert!(parse_upstream_addr("[::1]:0", None).is_err());
        assert!(parse_upstream_addr("[::1]:65536", None).is_err());
        assert_eq!(
            parse_upstream_addr("[::1]:65535", None).unwrap().port,
            65535
        );
        // 非 ASCII 数字：Python `"[::1]:١٢"` 因 `str.isdigit()` 对阿拉伯-印度数字
        // 为真而**解析成 port=12**（实测），Rust 按 ASCII 数字口径拒绝。
        // 属已知边界分叉：非 ASCII 端口在配置落库前已被 `config.validate_config`
        // / `api._validate_upstream` 的 1..=65535 校验与后续 getaddrinfo 拦住，
        // 且 `HOST_CHARS` 白名单本就是 ASCII，故不改变任何可落库配置的结果。
        assert!(parse_upstream_addr("[::1]:١٢", None).is_err());
    }

    #[test]
    fn bare_ipv6_branch_never_splits_port() {
        // ---- 分支 2: 裸 IPv6（冒号 > 1）→ 整体作 host + 默认端口 ----
        let p = parse_upstream_addr("::1", None).unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 53, "不得把 ::1 的末段切成 port=1");
        let p = parse_upstream_addr("2001:db8::1", None).unwrap();
        assert_eq!(p.host, "2001:db8::1");
        assert_eq!(p.port, 53);
        let p = parse_upstream_addr("2001:db8::1:5353", None).unwrap();
        assert_eq!(p.host, "2001:db8::1:5353", "整段保留，不切末段");
        assert_eq!(p.port, 53);
        // 裸 v6 + 不提供 scheme：必须**显式**报错（不再返回 DoQ）。
        let e = parse_upstream_addr("quic://2001:db8::1", None).unwrap_err();
        assert!(
            e.to_string().contains(REMOVED_PROTO_MSG),
            "quic:// 必须报「不提供」: {e}"
        );
    }

    #[test]
    fn plain_host_branch_splits_only_numeric_port() {
        // ---- 分支 3: 普通 host ----
        let p = parse_upstream_addr("example.com:5353", None).unwrap();
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 5353);
        let p = parse_upstream_addr("1.1.1.1:53", Some("udp")).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("1.1.1.1", 53));
        // host: 非数字端口 / 尾随冒号 → 拒绝（Python 残留单冒号检查）。
        assert!(
            parse_upstream_addr("example.com:", None).is_err(),
            "host: 必须拒绝"
        );
        assert!(parse_upstream_addr("example.com:abc", None).is_err());
        assert!(parse_upstream_addr("example.com:0", None).is_err());
        assert!(parse_upstream_addr("example.com:65536", None).is_err());
        assert_eq!(
            parse_upstream_addr("example.com:65535", None).unwrap().port,
            65535
        );
        // scheme + host:port。
        let p = parse_upstream_addr("https://dns.google:8443/dns-query", None).unwrap();
        assert_eq!(
            (p.proto, p.host.as_str(), p.port, p.url.as_str()),
            (Proto::Doh, "dns.google", 8443, "/dns-query")
        );
        // 非 dohish 协议丢弃路径（对齐 Python :285-290 无条件切掉 `/` 之后）。
        let p = parse_upstream_addr("udp://h/p", None).unwrap();
        assert_eq!((p.host.as_str(), p.url.as_str()), ("h", ""));
    }

    #[test]
    fn scheme_and_defaults_matrix() {
        let p = parse_upstream_addr("https://dns.google/dns-query", None).unwrap();
        assert_eq!(
            (p.proto, p.port, p.url.as_str()),
            (Proto::Doh, 443, "/dns-query")
        );
        let p = parse_upstream_addr("http://dns.google/x", None).unwrap();
        assert_eq!((p.proto, p.port), (Proto::Doh, 80), "明文 http:// 默认 80");
        let p = parse_upstream_addr("h3://dns.google", None).unwrap();
        assert_eq!((p.proto, p.port), (Proto::Doh3, 443));
        // `tls://` / `dot://` / `quic://` / `doq://` 四种写法
        // 一律返回**同一个**明确错误；`proto_sel=dot|doq` 同理（不得静默降级成 udp）。
        for raw in [
            "tls://1.1.1.1",
            "dot://dns.google",
            "quic://dns.adguard.com:8853",
            "doq://dns.adguard.com:8853",
        ] {
            let e = parse_upstream_addr(raw, None).unwrap_err();
            assert!(
                e.to_string().contains(REMOVED_PROTO_MSG),
                "{raw} 必须报「不提供」: {e}"
            );
        }
        for sel in ["dot", "doq", "DoT", "DoQ"] {
            let e = parse_upstream_addr("dns.google", Some(sel)).unwrap_err();
            assert!(
                e.to_string().contains(REMOVED_PROTO_MSG),
                "proto_sel={sel} 必须报「不提供」: {e}"
            );
        }
        // proto_sel 生效 / 未知 proto_sel 拒绝。
        let p = parse_upstream_addr("dns.google", Some("doh")).unwrap();
        assert_eq!((p.proto, p.url.as_str()), (Proto::Doh, "/dns-query"));
        let p = parse_upstream_addr("dns.google", Some("auto")).unwrap();
        assert_eq!(p.proto, Proto::Udp);
        assert!(parse_upstream_addr("dns.google", Some("bogus")).is_err());
        assert!(parse_upstream_addr("bogus://h", None).is_err());
        // 空串 / 超长 / 非法字符。
        assert!(parse_upstream_addr("", None).is_err());
        assert!(parse_upstream_addr("  ", None).is_err());
        assert!(parse_upstream_addr(&format!("{}.com", "a".repeat(252)), None).is_err());
        assert!(parse_upstream_addr("bad host", None).is_err());
        assert!(parse_upstream_addr("bad;host", None).is_err());
    }

    #[test]
    fn host_port_strips_brackets_like_python() {
        // 对齐 Python `upstream._host_port`：取括号内内容 + 传入端口。
        assert_eq!(
            host_port("[::1]:5300", Some(53), Proto::Udp),
            ("::1".to_string(), 53),
            "Python _host_port 返回 (addr[1:idx], port)，忽略括号后的 :5300"
        );
        assert_eq!(
            host_port("[::1]", None, Proto::Doh),
            ("::1".to_string(), 443)
        );
        assert_eq!(
            host_port("2001:db8::1", Some(53), Proto::Udp),
            ("2001:db8::1".to_string(), 53),
            "裸 v6 不切端口"
        );
        // 未闭合方括号：保守返回原文，不静默截断。
        assert_eq!(
            host_port("[::1", Some(53), Proto::Udp),
            ("[::1".to_string(), 53)
        );
        // 无方括号时的内嵌端口。
        assert_eq!(
            host_port("1.1.1.1:5353", None, Proto::Udp),
            ("1.1.1.1".to_string(), 5353)
        );
        assert_eq!(
            host_port("example.com:abc", Some(53), Proto::Udp),
            ("example.com:abc".to_string(), 53),
            "非数字端口不切"
        );
    }

    #[test]
    fn is_hostname_and_is_v6() {
        assert!(is_hostname("example.com"));
        assert!(!is_hostname("8.8.8.8"));
        assert!(!is_hostname("::1"));
        assert!(
            !is_hostname("[::1]"),
            "带方括号视为非 hostname（避免 getaddrinfo）"
        );
        assert!(!is_hostname(""));
        assert!(is_v6("::1"));
        assert!(is_v6("fe80::1%eth0"), "%scope 必须剥离后再判定");
        assert!(!is_v6("1.2.3.4"));
    }

    /// 回归：`url` 是路径，完整 URL 绝不能整串进入 request-target / H3 `:path`。
    #[test]
    fn request_path_normalizes_url_forms() {
        // 路径形态原样保留。
        assert_eq!(request_path("/dns-query", true), "/dns-query");
        assert_eq!(request_path("dns-query", true), "/dns-query");
        assert_eq!(request_path("/resolve?a=1", true), "/resolve?a=1");
        // 空串：加密协议默认 DoH 路径；明文协议不带路径。
        assert_eq!(request_path("", true), "/dns-query");
        assert_eq!(request_path("   ", true), "/dns-query");
        assert_eq!(request_path("", false), "");
        // 明文协议即使配置里写了路径也必须为空（回归：曾把 udp 也补成 "/dns-query"）。
        assert_eq!(request_path("/dns-query", false), "");
        assert_eq!(request_path("dns-query", false), "");
        assert_eq!(request_path("https://dns.google/dns-query", false), "");
        // 完整 URL 形态（缺陷原样）：只取 authority 之后的路径。
        assert_eq!(
            request_path("https://dns.alidns.com:443/dns-query", true),
            "/dns-query"
        );
        assert_eq!(
            request_path("http://127.0.0.1:8053/dns-query", true),
            "/dns-query"
        );
        assert_eq!(
            request_path("https://dns.google/dns-query?x=1", true),
            "/dns-query?x=1"
        );
        // 无路径的完整 URL → 默认路径。
        assert_eq!(request_path("https://dns.google", true), "/dns-query");
        // 关键不变量：结果永远不以 `//` 或 scheme 开头。
        for raw in [
            "",
            "/dns-query",
            "dns-query",
            "https://dns.alidns.com:443/dns-query",
            "https://dns.google",
        ] {
            let p = request_path(raw, true);
            assert!(p.starts_with('/'), "{raw:?} → {p:?} 必须以 / 开头");
            assert!(!p.starts_with("//"), "{raw:?} → {p:?} 不得以 // 开头");
            assert!(
                !p.contains("://"),
                "{raw:?} → {p:?} 不得含 scheme（缺陷回归）"
            );
        }
    }

    /// 连接层 SSRF 判据矩阵 —— 内网/保留全拒，全球单播放行；
    /// 字面量上游同样过闸（不再依赖写入期闸门）。
    #[test]
    fn ssrf_non_global_matrix_and_literal_gate() {
        let bad = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ];
        for s in bad {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_non_global_ip(ip), "{s} 必须判为非全球单播");
            assert!(
                literal_ip_allowed(s, false).is_none(),
                "{s} 在 allow_private_ip=false 时必须被连接层拒绝"
            );
            assert_eq!(
                literal_ip_allowed(s, true),
                Some(ip),
                "{s} 在 allow_private_ip=true 时必须放行"
            );
        }
        // IPv6 过渡地址按内嵌 v4 判据 —— 公网 v4 放行（IPv6-only /
        // DNS64 / 6to4 / Teredo 部署可用），内嵌私网仍拒绝。
        let transition_bad = [
            "64:ff9b::a00:1",           // NAT64 → 10.0.0.1
            "64:ff9b::7f00:1",          // NAT64 → 127.0.0.1
            "64:ff9b:1::1",             // local-use 非 /96 形态
            "2002:0a00:0001::1",        // 6to4 → 10.0.0.1
            "2002:7f00:0001::1",        // 6to4 → 127.0.0.1
            "2001:0:0a00:0001:0:0:0:1", // Teredo server = 10.0.0.1（client 也会被检查）
        ];
        for s in transition_bad {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_non_global_ip(ip), "{s} 内嵌私网 v4，必须判非全球单播");
            assert!(literal_ip_allowed(s, false).is_none(), "{s} 必须被拒");
        }
        let transition_good = [
            "64:ff9b::808:808",  // NAT64 → 8.8.8.8
            "2002:0808:0808::1", // 6to4 → 8.8.8.8
            // Teredo：server 8.8.8.8，client = !8.8.4.4 = 247.247.251.251。
            "2001:0:808:808:0:0:f7f7:fbfb",
        ];
        for s in transition_good {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_non_global_ip(ip), "{s} 内嵌公网 v4，必须判全球单播");
            assert_eq!(literal_ip_allowed(s, false), Some(ip), "{s} 必须放行");
        }
        let good = ["8.8.8.8", "1.1.1.1", "223.5.5.5", "2606:4700:4700::1111"];
        for s in good {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_non_global_ip(ip), "{s} 必须是全球单播");
            assert_eq!(literal_ip_allowed(s, false), Some(ip));
        }
        // 「全部 IP 校验」：公网 + 内网混合也必须整批拒绝（DNS rebinding 典型形态）。
        let mixed: Vec<IpAddr> = vec!["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        assert!(!resolved_ips_allowed(&mixed, false));
        assert!(resolved_ips_allowed(&mixed, true));
        assert!(resolved_ips_allowed(&["8.8.8.8".parse().unwrap()], false));
        assert!(!resolved_ips_allowed(&[], false), "空解析结果不得放行");
    }

    /// 自定义 NAT64 `/96` 前缀按内嵌 IPv4 判据 —— 默认不识别
    /// （与 一致），显式声明后内嵌私网拒绝、内嵌公网放行；非法长度/主机位拒绝。
    #[test]
    fn custom_nat64_prefix_embeds_ipv4() {
        // 全局前缀表是进程级状态，测试并行时用局部互斥避免互相干扰。
        let _g = NAT64_TABLE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let public: IpAddr = "2a00:64::808:808".parse().unwrap(); // → 8.8.8.8
        let private: IpAddr = "2a00:64::a00:1".parse().unwrap(); // → 10.0.0.1
                                                                 // 未声明时两者都是普通全球单播（2a00::/12），默认行为与一致。
        assert!(!is_non_global_ip(public));
        assert!(!is_non_global_ip(private));

        set_nat64_prefixes(&["2a00:64::/96".to_string()]).expect("合法 /96 前缀必须被接受");
        assert!(
            !is_non_global_ip(public),
            "内嵌 8.8.8.8 的 NAT64 地址必须放行"
        );
        assert!(
            is_non_global_ip(private),
            "内嵌 10.0.0.1 的 NAT64 地址必须拒绝"
        );
        // GET 语义 = **完整生效集合**（WKP 在前 + 自定义追加）。
        assert_eq!(
            nat64_prefixes(),
            vec!["64:ff9b::/96".to_string(), "2a00:64::/96".to_string()]
        );

        // RFC 6052 /64 —— 内嵌 IPv4 在 bits 72..104。
        // RFC 6052 §2.4 的示例：2001:db8:122:344::/64 + 192.0.2.33
        // ⇒ 2001:db8:122:344:c0:2:2100:0。
        set_nat64_prefixes(&["2001:db8:122:344::/64".to_string()])
            .expect("RFC 6052 /64 必须被接受");
        let rfc64_public: IpAddr = "2001:db8:122:344:c0:2:2100:0".parse().unwrap();
        assert_eq!(
            nat64_embedded_v4(match rfc64_public {
                IpAddr::V6(v) => v,
                IpAddr::V4(_) => unreachable!(),
            }),
            Some(Ipv4Addr::new(192, 0, 2, 33)),
            "/64 必须按 RFC 6052 提取内嵌 IPv4"
        );
        assert!(
            is_non_global_ip(rfc64_public),
            "内嵌 192.0.2.33 是文档段 ⇒ 仍按 v4 判据拒绝"
        );
        // 上面的 192.0.2.0/24 是文档段（is_non_global_v4 = true），改用真实公网 8.8.8.8。
        let rfc64_pub8 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0x0122, 0x0344, 0x0008, 0x0808, 0x0800, 0x0000,
        ));
        assert!(!is_non_global_ip(rfc64_pub8), "/64 内嵌 8.8.8.8 必须放行");
        let rfc64_priv = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0x0122, 0x0344, 0x000a, 0x0000, 0x0100, 0x0000,
        ));
        assert_eq!(
            nat64_embedded_v4(match rfc64_priv {
                IpAddr::V6(v) => v,
                IpAddr::V4(_) => unreachable!(),
            }),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert!(
            is_non_global_ip(rfc64_priv),
            "/64 内嵌 10.0.0.1 必须拒绝（private 字面量不得绕过）"
        );
        // 前缀外地址不得被 /64 规则误判（用 2a00:64::/64：2a00:65:: 不在前缀内且是公网）。
        set_nat64_prefixes(&["2a00:64::/64".to_string()]).expect("合法 /64 前缀必须被接受");
        assert!(
            !is_non_global_ip("2a00:65:0:0:c0:2:2100:0".parse().unwrap()),
            "前缀外地址不得被 /64 规则误判"
        );
        assert!(
            is_non_global_ip("2a00:64:0:0:a:0:100:0".parse().unwrap()),
            "/64 内嵌 10.0.0.1 必须拒绝"
        );

        // RFC 6052 §2.4 的六种长度示例都必须提取出 192.0.2.33。
        for (prefix, addr) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::c000:221"),
        ] {
            set_nat64_prefixes(&[prefix.to_string()])
                .unwrap_or_else(|e| panic!("RFC 6052 示例 {prefix} 必须被接受：{e}"));
            let v6: Ipv6Addr = addr.parse().unwrap();
            assert_eq!(
                nat64_embedded_v4(v6),
                Some(Ipv4Addr::new(192, 0, 2, 33)),
                "{prefix} 的 RFC 6052 提取结果必须是 192.0.2.33"
            );
        }

        // 非法前缀：长度不在 RFC 6052 六种之内、主机位非零、非 CIDR —— 全部 fail-closed。
        assert!(set_nat64_prefixes(&["2a00:64::/33".to_string()]).is_err());
        assert!(set_nat64_prefixes(&["2a00:64::/0".to_string()]).is_err());
        assert!(set_nat64_prefixes(&["2a00:64::1/96".to_string()]).is_err());
        assert!(set_nat64_prefixes(&["2a00:64::1/64".to_string()]).is_err());
        assert!(set_nat64_prefixes(&["2a00:64::".to_string()]).is_err());

        // 条数上限 16（不含始终生效的 WKP）。
        let many: Vec<String> = (0..16).map(|i| format!("2a00:{i:04x}::/96")).collect();
        set_nat64_prefixes(&many).expect("16 条自定义前缀必须被接受");
        assert_eq!(nat64_prefixes().len(), 17, "WKP + 16 条");
        let mut too_many = many.clone();
        too_many.push("2a01:1::/96".to_string());
        assert!(
            set_nat64_prefixes(&too_many).is_err(),
            "第 17 条自定义前缀必须被拒绝"
        );
        // 显式把 WKP 写进列表：去重、不占自定义名额、GET 仍只有一条 WKP。
        set_nat64_prefixes(&["64:ff9b::/96".to_string()]).expect("WKP 必须被接受（去重）");
        assert_eq!(nat64_prefixes(), vec!["64:ff9b::/96".to_string()]);

        // 恢复默认：只有 well-known 前缀生效。
        set_nat64_prefixes(&[]).expect("清空必须成功");
        assert!(
            !is_non_global_ip(private),
            "清空自定义后不得再按 NAT64 判据"
        );
        assert!(is_non_global_ip("64:ff9b::a00:1".parse().unwrap()));
        assert!(!is_non_global_ip("64:ff9b::808:808".parse().unwrap()));
    }

    /// NAT64 前缀**重叠必须拒绝**（含与始终生效的 WKP 重叠）；
    /// 同前缀重复仍幂等去重；`Nat64Table::find` 取**最长前缀匹配**（运行期兜底）。
    #[test]
    fn nat64_overlap_rejected_and_find_longest_match() {
        let _g = NAT64_TABLE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        // /64 + /96 重叠（两者都含 2a00:64:0:0:0:1::/96）：配置期必须拒绝。
        let err = set_nat64_prefixes(&[
            "2a00:64::/64".to_string(),
            "2a00:64:0:0:0:1::/96".to_string(),
        ])
        .expect_err("/64 与 /96 重叠必须被拒绝");
        assert!(err.contains("重叠"), "错误文案必须点名重叠：{err}");
        // 顺序无关。
        assert!(set_nat64_prefixes(&[
            "2a00:64:0:0:0:1::/96".to_string(),
            "2a00:64::/64".to_string(),
        ])
        .is_err());
        // 与始终生效的 WKP `64:ff9b::/96` 重叠同样拒绝。
        let err =
            set_nat64_prefixes(&["64:ff9b::/64".to_string()]).expect_err("与 WKP 重叠必须被拒绝");
        assert!(err.contains("重叠") && err.contains("WKP"), "{err}");
        // 同前缀重复 = 幂等去重（GET → PUT 语义），**不是**重叠错误。
        set_nat64_prefixes(&["2a00:64::/96".to_string(), "2a00:64::/96".to_string()])
            .expect("同前缀重复必须去重而不是报重叠");
        assert_eq!(
            nat64_prefixes(),
            vec!["64:ff9b::/96".to_string(), "2a00:64::/96".to_string()]
        );

        // 运行期兜底：即便表里出现重叠（防御性构造），find 必须取最长前缀而不是首个。
        let p64 = Nat64Prefix {
            net: u128::from("2a00:64::".parse::<Ipv6Addr>().unwrap()),
            plen: 64,
        };
        let p96 = Nat64Prefix {
            net: u128::from("2a00:64:0:0:0:1::".parse::<Ipv6Addr>().unwrap()),
            plen: 96,
        };
        let table = Nat64Table::build(vec![p64, p96]);
        let both: Ipv6Addr = "2a00:64:0:0:0:1:a00:1".parse().unwrap();
        let hit = table.find(u128::from(both)).expect("必须命中");
        assert_eq!(hit.plen, 96, "重叠时必须取最长前缀（不是首个匹配）");
        assert_eq!(
            hit.embedded_v4(u128::from(both)),
            Ipv4Addr::new(10, 0, 0, 1)
        );
        let only64: Ipv6Addr = "2a00:64:0:0:0:2:a00:1".parse().unwrap();
        assert_eq!(
            table.find(u128::from(only64)).map(|p| p.plen),
            Some(64),
            "只落 /64 的地址必须命中 /64"
        );

        set_nat64_prefixes(&[]).expect("恢复默认");
    }
}
