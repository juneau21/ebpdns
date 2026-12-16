//! 响应结构校验：`_is_header_only`（QDCOUNT!=1 拒绝）、qid 提取，
//! 以及按上游自适应降级的 0x20 大小写校验状态机（对齐 Python `upstream.py`）。
//!
//! 降级状态回到**上游维度**，
//! 但用「连续 N 个**不同 qid**的独立查询失配」判定，既保留的自愈能力，
//! 又不让单次查询内的重复伪造响应把校验关掉：
//!
//! * 每个上游一条状态：`misses` / `last_qid` / `disabled_since` / `last_seen`；
//! * 同一 qid 的重复失配**不累计**（单查询多伪造最多只算 1 次）；
//! * 连续 3 个**不同 qid**的查询失配 ⇒ 对该上游降级 600 s；成功响应清零；
//! * map 以**上游**为键（不再含随机 qid），`last_seen` 超 600 s 清理、
//!   上游删除时清理、容量上限 4096 条。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ebpdns_proto::query::check_0x20;

/// 连续多少次 0x20 大小写失配后对该上游关闭 0x20 校验（Python `_0x20_FAIL_LIMIT`）。
const FAIL_LIMIT: u32 = 3;
/// 降级后多少秒自动重新启用 0x20 校验（Python `_0x20_RECOVER_S`）。
const RECOVER_SECS: u64 = 600;
/// 状态条目长期无活动（`last_seen` 超过该秒数）即回收。
const STATE_IDLE_SECS: u64 = 600;
/// 异常/被控上游 id 的容量上限（正常部署为几十个上游）。
const STATE_MAX: usize = 4096;
/// 每累计多少次失配触发一次 O(1) 抽样清理；失配是低频路径，不会成为热路径负担。
const CLEANUP_EVERY: u64 = 256;

/// 单个上游的 0x20 状态。
///
/// `last_qid` 用于「同一查询内只计一次」；不同 qid 的连续
/// 失配才是独立查询证据。`disabled_since` / `last_seen` 承担 600 s 降级与回收。
struct X20State {
    /// 连续失配的**独立查询**数（同一 qid 重复失配不累计）。
    misses: u32,
    /// 最近一次计入失配的查询 qid（用于同查询去重）。
    last_qid: Option<u16>,
    /// 降级（关闭 0x20 校验）时刻；None 表示未降级。
    disabled_since: Option<Instant>,
    /// 最近一次状态活动（失配/成功）时刻；用于 600 s 回收。
    last_seen: Instant,
}

impl X20State {
    fn new(now: Instant) -> Self {
        Self {
            misses: 0,
            last_qid: None,
            disabled_since: None,
            last_seen: now,
        }
    }

    /// 若降级窗口已满，恢复 0x20 校验。返回是否发生了恢复。
    fn maybe_recover(&mut self, now: Instant) -> bool {
        if let Some(since) = self.disabled_since {
            if now.duration_since(since).as_secs() >= RECOVER_SECS {
                self.disabled_since = None;
                self.misses = 0;
                self.last_qid = None;
                self.last_seen = now;
                return true;
            }
        }
        false
    }
}

/// 按上游自适应降级的 0x20 投毒防护状态机。
///
/// 部分上游/中间盒会把查询名规范化为小写后回显，导致逐位失配 → 响应被误当投毒丢弃。
/// 按上游统计**跨查询**的连续失配，达 [`FAIL_LIMIT`] 后关闭该校验（直接接受 qid/源校验
/// 通过的响应），满 [`RECOVER_SECS`] 后自动重新启用。
///
/// 热路径不分配 `String`（map 用 `&str` 借用查找），且只有当查询名
/// 确实含大写（即 0x20 随机化生效）时才进入状态机；成功路径在没有既有失配时直接返回
/// （`active_states == 0`），健康部署下每条查询零分配、零全局状态锁争用。
#[derive(Default)]
pub struct X20Controller {
    /// 上游 id → 单上游状态。上游 id 只在**首次失配**时 `to_string` 一次。
    inner: parking_lot::Mutex<HashMap<String, Arc<parking_lot::Mutex<X20State>>>>,
    /// 当前 map 中的条目数（无锁快判：为 0 时成功路径直接返回）。
    active_states: AtomicUsize,
    /// 累计失配 / 降级次数（观测用；`warn!` 同时带出）。
    mismatches: AtomicU64,
    downgrades: AtomicU64,
}

impl X20Controller {
    pub fn new() -> Self {
        Self::default()
    }

    /// 累计 0x20 失配次数（跨上游/查询）。
    pub fn mismatch_total(&self) -> u64 {
        self.mismatches.load(Ordering::Relaxed)
    }

    /// 累计因失配而临时关闭 0x20 的次数。
    pub fn downgrade_total(&self) -> u64 {
        self.downgrades.load(Ordering::Relaxed)
    }

    /// 取已有状态（**不创建**、不分配）；供成功/查询判定等热路径使用。
    fn existing_state(&self, up_id: &str) -> Option<Arc<parking_lot::Mutex<X20State>>> {
        self.inner.lock().get(up_id).cloned()
    }

    /// 取或创建状态。只有**首次失配**才会为该上游分配一个 `String` + `Arc`。
    fn state_for(&self, up_id: &str, now: Instant) -> Arc<parking_lot::Mutex<X20State>> {
        let mut g = self.inner.lock();
        if let Some(st) = g.get(up_id) {
            return st.clone();
        }
        let st = Arc::new(parking_lot::Mutex::new(X20State::new(now)));
        g.insert(up_id.to_string(), st.clone());
        self.active_states.fetch_add(1, Ordering::Relaxed);
        st
    }

    /// 该上游当前是否已降级（跳过 0x20 校验）。
    ///
    /// 若 600 s 窗口已满，在这里就地恢复并返回 `false`（下一次失配重新开始计数）。
    pub fn is_disabled(&self, up_id: &str, now: Instant) -> bool {
        let Some(st) = self.existing_state(up_id) else {
            return false;
        };
        let mut e = st.lock();
        e.maybe_recover(now);
        e.disabled_since.is_some()
    }

    /// 记录一次 0x20 失配，并返回本条响应是否可接受（`true` = 已降级，接受）。
    ///
    /// 达到阈值时**本次也接受**，避免阈值处再白丢一条、把 600 s 窗口拖后。
    pub fn note_mismatch_accept(&self, up_id: &str, qid: u16, now: Instant) -> bool {
        if up_id.is_empty() {
            return false;
        }
        let n = self.mismatches.fetch_add(1, Ordering::Relaxed) + 1;
        let st = self.state_for(up_id, now);
        let accepted = {
            let mut e = st.lock();
            e.maybe_recover(now);
            if e.disabled_since.is_some() {
                e.last_seen = now;
                true // 已降级：接受。
            } else if e.last_qid == Some(qid) {
                // 同一 qid 的重复失配不累计（单查询内多伪造最多算 1 次）。
                e.last_seen = now;
                false
            } else {
                e.last_qid = Some(qid);
                e.misses = e.misses.saturating_add(1);
                e.last_seen = now;
                if e.misses >= FAIL_LIMIT {
                    e.disabled_since = Some(now);
                    let d = self.downgrades.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(
                        upstream = %up_id,
                        qid,
                        misses = e.misses,
                        downgrade_total = d,
                        mismatch_total = n,
                        "0x20 反投毒在连续 {} 个独立查询失配后临时降级 600s（该上游自愈窗口）",
                        FAIL_LIMIT,
                    );
                    true // 本次触发降级：接受，避免阈值处误丢。
                } else {
                    false
                }
            }
        };
        drop(st);
        if n.is_multiple_of(CLEANUP_EVERY) {
            self.cleanup(now);
        }
        accepted
    }

    /// 记录一次 0x20 通过（或已降级后接受）的响应：清零该上游的连续失配计数。
    ///
    /// 没有任何既有失配时（`active_states == 0`）直接返回，
    /// 正常部署的成功路径不取全局锁、不分配。
    pub fn record_success(&self, up_id: &str, now: Instant) {
        if up_id.is_empty() || self.active_states.load(Ordering::Relaxed) == 0 {
            return;
        }
        let Some(st) = self.existing_state(up_id) else {
            return;
        };
        let mut e = st.lock();
        e.misses = 0;
        e.last_qid = None;
        e.last_seen = now;
    }

    /// 删除上游时清理其 0x20 状态（对齐 Python `discard_upstream_conns`）。
    pub fn discard(&self, up_id: &str) {
        if self.inner.lock().remove(up_id).is_some() {
            self.active_states.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// 清理 `last_seen` 超过 600 s 的条目；仍超容量时按最早期淘汰。
    ///
    /// 只在失配路径每 [`CLEANUP_EVERY`] 次触发一次（低频），不在每条查询的热路径上。
    fn cleanup(&self, now: Instant) {
        let entries: Vec<(String, Arc<parking_lot::Mutex<X20State>>)> = {
            let g = self.inner.lock();
            if g.is_empty() {
                return;
            }
            g.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut live: Vec<(String, Instant)> = Vec::with_capacity(entries.len());
        let mut remove: Vec<String> = Vec::new();
        for (k, st) in &entries {
            let e = st.lock();
            if now.duration_since(e.last_seen).as_secs() >= STATE_IDLE_SECS {
                remove.push(k.clone());
            } else {
                live.push((k.clone(), e.last_seen));
            }
        }
        if live.len() > STATE_MAX {
            // 仍超限：按 last_seen 最早期淘汰（防御异常/被控上游 id 撑爆内存）。
            live.sort_by_key(|(_, t)| *t);
            let excess = live.len() - STATE_MAX;
            for (k, _) in live.into_iter().take(excess) {
                remove.push(k);
            }
        }
        if remove.is_empty() {
            return;
        }
        let mut g = self.inner.lock();
        let mut removed = 0usize;
        for k in remove {
            if g.remove(&k).is_some() {
                removed += 1;
            }
        }
        drop(g);
        if removed > 0 {
            self.active_states.fetch_sub(removed, Ordering::Relaxed);
        }
    }

    /// 测试/诊断：当前状态条目数（有界性证据）。
    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().len()
    }
}

/// 是否为畸形 / header-only 响应（QDCOUNT != 1 即拒绝）。
///
/// 对齐 Python `_is_header_only`：合法响应恒 echo 查询的 question（QDCOUNT==1），
/// 故 qdcount!=1 本身即结构异常。`len<12` 的短帧由调用方前置长度判断兜底，此处返回 false。
pub fn is_header_only(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    // data[4:6] 为 QDCOUNT。
    let qd = u16::from_be_bytes([data[4], data[5]]);
    qd != 1
}

/// 取响应/查询的 DNS qid（前 2 字节）。长度不足返回 `None`。
pub fn qid_of(data: &[u8]) -> Option<u16> {
    if data.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([data[0], data[1]]))
}

/// 查询报文的 qname 是否含 ASCII 大写字母（即 0x20 随机化**确实生效**）。
///
/// 全小写/无字母的查询没有可被上游“小写归一”破坏的大小写信息，不应进入降级状态机，
/// 否则会把「配置关闭 0x20 后的普通失配」误算成 case-folding 证据。
pub fn qname_has_uppercase(msg: &[u8]) -> bool {
    if msg.len() < 12 {
        return false;
    }
    let mut pos = 12usize;
    while pos < msg.len() {
        let ln = msg[pos] as usize;
        if ln == 0 {
            return false;
        }
        // question 区不应出现压缩指针/非法标签；按“无大写”处理（由 check_0x20 fail-closed）。
        if ln & 0xC0 != 0 {
            return false;
        }
        pos += 1;
        let end = match pos.checked_add(ln) {
            Some(e) if e <= msg.len() => e,
            _ => return false,
        };
        if msg[pos..end].iter().any(u8::is_ascii_uppercase) {
            return true;
        }
        pos = end;
    }
    false
}

/// 对一条明文（UDP/裸 TCP）响应做 0x20 校验判定。
///
/// 返回 `true` = 接受该响应；`false` = 失配且未降级，应丢弃继续等。
/// 同时按结果更新连续失配计数（成功清零；失配累计）。`counted` 标记本查询是否已计过一次失配。
pub fn evaluate_x20(
    ctrl: &X20Controller,
    up_id: &str,
    query: &[u8],
    response: &[u8],
    now: Instant,
    counted: &mut bool,
) -> bool {
    // 0x20 未启用（查询名无大写）⇒ 不进入状态机、不取全局锁；
    // 字节级一致性检查仍执行（失配响应一律丢弃）。
    if !qname_has_uppercase(query) {
        return check_0x20(query, response);
    }
    let qid = match qid_of(query) {
        Some(q) => q,
        None => return false,
    };
    if check_0x20(query, response) {
        ctrl.record_success(up_id, now);
        return true;
    }
    // 失配：只有第一次（本查询尚未计过）才进入状态机；后续不再重复累计。
    if *counted {
        // 本查询已计过失配：直接按当前降级态判定（单次加锁读）。
        return ctrl.is_disabled(up_id, now);
    }
    *counted = true;
    ctrl.note_mismatch_accept(up_id, qid, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 构造一条查询/响应报文：`name` 按点分标签写入，qtype=A、qclass=IN。
    fn msg(name: &str, qid: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(qid.to_be_bytes());
        v.extend(0x8180u16.to_be_bytes()); // flags（QR 位无影响；check_0x20 只看 question）
        v.extend(1u16.to_be_bytes()); // qdcount
        v.extend(0u16.to_be_bytes());
        v.extend(0u16.to_be_bytes());
        v.extend(0u16.to_be_bytes());
        for label in name.split('.').filter(|s| !s.is_empty()) {
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0);
        v.extend(1u16.to_be_bytes()); // A
        v.extend(1u16.to_be_bytes()); // IN
        v
    }

    /// 把报文的 qname 字节全部转小写（模拟“规范化大小写”的上游/中间盒）。
    fn lowercase_qname(mut m: Vec<u8>) -> Vec<u8> {
        let mut pos = 12usize;
        loop {
            let ln = m[pos] as usize;
            if ln == 0 {
                break;
            }
            for b in &mut m[pos + 1..pos + 1 + ln] {
                *b = b.to_ascii_lowercase();
            }
            pos += 1 + ln;
        }
        m
    }

    #[test]
    fn header_only_tightened() {
        // qd=1/an=1 正常；qd=1/an=0 (NODATA/NXDOMAIN) 放行。
        let resp = |qd: u16, an: u16| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend(0x1234u16.to_be_bytes());
            v.extend(0x8180u16.to_be_bytes());
            v.extend(qd.to_be_bytes());
            v.extend(an.to_be_bytes());
            v.extend(0u16.to_be_bytes());
            v.extend(0u16.to_be_bytes());
            v
        };
        assert!(!is_header_only(&resp(1, 1)));
        assert!(!is_header_only(&resp(1, 0)));
        assert!(is_header_only(&resp(0, 0)));
        assert!(is_header_only(&resp(0, 5)));
        assert!(!is_header_only(&[0u8; 8]));
    }

    #[test]
    fn qname_uppercase_detection() {
        assert!(qname_has_uppercase(&msg("MiXeD.Example.COM", 1)));
        assert!(!qname_has_uppercase(&msg("mixed.example.com", 1)));
        assert!(!qname_has_uppercase(&msg("1234.5678", 1)));
        assert!(!qname_has_uppercase(&[0u8; 8]));
    }

    /// 连续 3 个**不同 qid**的查询失配 ⇒ 第 3 次起降级；
    /// 这与 行为一致，且必须在第 3 次就接受（不白丢）。
    #[test]
    fn x20_downgrade_after_three_distinct_queries() {
        let c = X20Controller::new();
        let now = Instant::now();
        assert!(!c.note_mismatch_accept("up", 1, now));
        assert!(!c.is_disabled("up", now));
        assert!(!c.note_mismatch_accept("up", 2, now));
        assert!(!c.is_disabled("up", now));
        assert!(
            c.note_mismatch_accept("up", 3, now),
            "第 3 个独立查询失配必须触发降级并接受本次"
        );
        assert!(c.is_disabled("up", now));
        assert_eq!(c.downgrade_total(), 1);
        assert_eq!(c.mismatch_total(), 3);
        // 已降级期间继续失配：接受。
        assert!(c.note_mismatch_accept("up", 4, now));
    }

    /// 同一 qid 的重复失配不累计（单查询多伪造最多算 1 次）。
    #[test]
    fn x20_same_qid_does_not_accumulate() {
        let c = X20Controller::new();
        let now = Instant::now();
        for _ in 0..10 {
            assert!(!c.note_mismatch_accept("up", 7, now));
        }
        assert!(!c.is_disabled("up", now), "同 qid 重复失配不得降级");
        assert_eq!(c.downgrade_total(), 0);
        // 另外两个不同 qid 才凑满 3 个独立查询。
        assert!(!c.note_mismatch_accept("up", 8, now));
        assert!(c.note_mismatch_accept("up", 9, now));
        assert!(c.is_disabled("up", now));
    }

    /// 成功响应清零连续失配（跨查询自愈语义）。
    #[test]
    fn x20_success_resets_misses() {
        let c = X20Controller::new();
        let now = Instant::now();
        assert!(!c.note_mismatch_accept("up", 1, now));
        assert!(!c.note_mismatch_accept("up", 2, now));
        c.record_success("up", now);
        assert!(!c.note_mismatch_accept("up", 3, now));
        assert!(!c.note_mismatch_accept("up", 4, now));
        assert!(c.note_mismatch_accept("up", 5, now), "清零后重新计满 3 次");
        assert!(c.is_disabled("up", now));
    }

    /// 降级 600 s 后自动恢复；恢复后的 3 个独立查询可再次降级（自愈 ≠ 永久关闭）。
    #[test]
    fn x20_recovers_after_window_and_can_downgrade_again() {
        let c = X20Controller::new();
        let t0 = Instant::now();
        for q in [1, 2, 3] {
            c.note_mismatch_accept("up", q, t0);
        }
        assert!(c.is_disabled("up", t0));
        let later = t0 + Duration::from_secs(601);
        assert!(!c.is_disabled("up", later), "600s 后必须恢复 0x20 校验");
        assert!(!c.note_mismatch_accept("up", 4, later));
        assert!(!c.note_mismatch_accept("up", 5, later));
        assert!(c.note_mismatch_accept("up", 6, later));
        assert_eq!(c.downgrade_total(), 2);
    }

    /// `last_seen` 超过 600 s 的条目被清理；容量上限 4096。
    #[test]
    fn x20_state_cleanup_and_capacity_bound() {
        let c = X20Controller::new();
        let now = Instant::now();
        let old = now - Duration::from_secs(601);
        c.note_mismatch_accept("stale-a", 1, old);
        c.note_mismatch_accept("stale-b", 2, old);
        c.note_mismatch_accept("live", 3, now);
        assert_eq!(c.len(), 3);
        c.cleanup(now);
        assert_eq!(c.len(), 1, "600s 未活动的条目必须回收");
        assert_eq!(c.active_states.load(Ordering::Relaxed), 1);

        let many = STATE_MAX + 100;
        for i in 0..many {
            let id = format!("up-{i}");
            c.note_mismatch_accept(&id, (i % 65535) as u16, now);
        }
        c.cleanup(now);
        assert!(
            c.len() <= STATE_MAX,
            "容量上限必须生效：len={} max={}",
            c.len(),
            STATE_MAX
        );
    }

    /// 删除上游时清理状态。
    #[test]
    fn x20_discard_removes_state() {
        let c = X20Controller::new();
        let now = Instant::now();
        c.note_mismatch_accept("up", 1, now);
        assert_eq!(c.len(), 1);
        c.discard("up");
        assert_eq!(c.len(), 0);
        assert_eq!(c.active_states.load(Ordering::Relaxed), 0);
    }

    /// 无大写的查询（0x20 未启用）不进入状态机 —— 失配仍拒绝，
    /// 但不会产生 map 条目 / 不累计失配。
    #[test]
    fn evaluate_x20_skips_state_machine_when_query_has_no_uppercase() {
        let c = X20Controller::new();
        let now = Instant::now();
        let q = msg("mixed.example.com", 0x1234);
        let resp = msg("MIXED.EXAMPLE.COM", 0x1234);
        let mut counted = false;
        assert!(!evaluate_x20(&c, "up", &q, &resp, now, &mut counted));
        assert!(!counted);
        assert_eq!(c.mismatch_total(), 0);
        assert_eq!(c.len(), 0);
    }

    /// 端到端：模拟“把 qname 统一小写回显”的上游，前 2 次丢弃、第 3 次降级接受。
    #[test]
    fn evaluate_x20_case_folding_upstream_recovers_on_third_query() {
        let c = X20Controller::new();
        let now = Instant::now();
        let mut accepted = Vec::new();
        for qid in 1u16..=4 {
            let q = msg("MiXeD.Example.COM", qid);
            let resp = lowercase_qname(msg("MiXeD.Example.COM", qid));
            let mut counted = false;
            accepted.push(evaluate_x20(&c, "up", &q, &resp, now, &mut counted));
        }
        assert_eq!(accepted, vec![false, false, true, true]);
        assert!(c.is_disabled("up", now));
    }
}
