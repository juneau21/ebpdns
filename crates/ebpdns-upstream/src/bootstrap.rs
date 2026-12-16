//! 上游主机名解析：UDP 热路径地址缓存（300s TTL）。
//!
//! 对齐 Python `upstream.py` 的 `_addr_cache` / `_cached_udp_addrs` /
//! `_resolve_host_once`。缓存有界（256 条），防无界增长。

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const ADDR_CACHE_TTL: Duration = Duration::from_secs(300);
const ADDR_CACHE_MAX: usize = 256;

struct Entry<T> {
    val: T,
    expire: Instant,
}

/// 域名上游解析器：UDP 地址缓存。
pub struct BootstrapResolver {
    /// host -> (IP 集合, 过期时刻)
    addr_cache: Mutex<HashMap<String, Entry<Vec<IpAddr>>>>,
}

impl Default for BootstrapResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl BootstrapResolver {
    pub fn new() -> Self {
        BootstrapResolver {
            addr_cache: Mutex::new(HashMap::new()),
        }
    }

    /// 解析 hostname 的 IP 集合（带 300s TTL 缓存）。
    ///
    /// 返回 IP 列表（先 A 后 AAAA，对齐 Python `_cached_udp_addrs`）。解析失败返回空 Vec。
    ///
    /// 这是上游连接层**唯一一次解析**。返回前按 `allow_private_ip`
    /// 校验**全部**IP：任一 loopback/私网/链路本地/ULA/CGNAT/保留地址 ⇒ 整批拒绝（空 Vec），
    /// 调用方只会用这批已校验的 IP 建连 —— 写入/探测闸门的另一次解析结果不再被信任，
    /// 因此 DNS rebinding 无法把连接目标换到内网。缓存的是原始解析结果（TTL 内钉死 IP），
    /// 每次返回仍重新过校验。
    pub async fn resolve_udp_addrs(
        &self,
        host: &str,
        port: u16,
        allow_private_ip: bool,
    ) -> Vec<IpAddr> {
        let now = Instant::now();
        if let Some(e) = self.addr_cache.lock().get(host) {
            if e.expire > now {
                return validated_or_empty(host, e.val.clone(), allow_private_ip);
            }
        }
        let ips = lookup_host(host, port).await;
        if ips.is_empty() {
            return ips;
        }
        let mut g = self.addr_cache.lock();
        g.insert(
            host.to_string(),
            Entry {
                val: ips.clone(),
                expire: now + ADDR_CACHE_TTL,
            },
        );
        evict_if_over(&mut g, ADDR_CACHE_MAX, now);
        drop(g);
        validated_or_empty(host, ips, allow_private_ip)
    }

    /// 删除上游时清理缓存。
    pub fn discard_host(&self, host: &str) {
        self.addr_cache.lock().remove(host);
    }
}

/// 连接层解析结果的最终闸门（全部 IP 校验，失败即整批拒绝）。
fn validated_or_empty(host: &str, ips: Vec<IpAddr>, allow_private_ip: bool) -> Vec<IpAddr> {
    if ips.is_empty() || crate::addr::resolved_ips_allowed(&ips, allow_private_ip) {
        return ips;
    }
    tracing::debug!(
        host = %host,
        ips = ?ips,
        allow_private_ip,
        "上游解析结果含内网/保留地址，连接层拒绝本次连接（SSRF/rebinding 防护）"
    );
    Vec::new()
}

fn evict_if_over<T>(g: &mut HashMap<String, Entry<T>>, max: usize, now: Instant) {
    if g.len() <= max {
        return;
    }
    // 先清过期项。
    let expired: Vec<String> = g
        .iter()
        .filter(|(_, e)| e.expire <= now)
        .map(|(k, _)| k.clone())
        .collect();
    for k in expired {
        g.remove(&k);
    }
    if g.len() > max {
        // 仍超限：按过期时刻淘汰最早期的 1/4。
        let mut items: Vec<(String, Instant)> =
            g.iter().map(|(k, e)| (k.clone(), e.expire)).collect();
        items.sort_by_key(|(_, exp)| *exp);
        let drop = items.len() / 4;
        for (k, _) in items.into_iter().take(drop) {
            g.remove(&k);
        }
    }
}

/// 异步解析 hostname 到 IP 列表（先 IPv4 后 IPv6）。
pub async fn lookup_host(host: &str, port: u16) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(iter) = tokio::net::lookup_host((host, port)).await {
        for sa in iter {
            match sa.ip() {
                IpAddr::V4(a) => v4.push(IpAddr::V4(a)),
                IpAddr::V6(a) => v6.push(IpAddr::V6(a)),
            }
        }
    }
    v4.extend(v6);
    v4
}
