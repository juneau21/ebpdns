//! 完整 DNS 报文解析（`parse_message`）。

use crate::constants::*;
use crate::error::ProtoError;
use crate::name::decode_name;
use crate::rdata::parse_rdata;
use crate::record::{Question, ResourceRecord};
use crate::ProtoResult;

/// 解析后的 DNS 报文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
    pub rcode: u8,
    pub opcode: u8,
    pub truncated: bool,
    pub ra: bool,
    pub rd: bool,
    pub questions: Vec<Question>,
    pub answers: Vec<ResourceRecord>,
    pub authority: Vec<ResourceRecord>,
    pub additional: Vec<ResourceRecord>,
}

impl Message {
    /// 响应 question 段数量（Python `answer_count`）。
    pub fn answer_count(&self) -> u16 {
        self.an
    }
}

fn be_u16(data: &[u8], pos: usize) -> Option<u16> {
    data.get(pos..pos + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn be_u32(data: &[u8], pos: usize) -> Option<u32> {
    data.get(pos..pos + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// 解析完整 DNS 报文。OPT RR 跳过（不入 additional）；畸形 rdata 的 RR 丢弃（fail-closed）。
pub fn parse_message(data: &[u8]) -> ProtoResult<Message> {
    if data.len() < 12 {
        return Err(ProtoError::truncated("message too short"));
    }
    let id = be_u16(data, 0).ok_or_else(|| ProtoError::malformed("bad header"))?;
    let flags = be_u16(data, 2).ok_or_else(|| ProtoError::malformed("bad header"))?;
    let qd = be_u16(data, 4).ok_or_else(|| ProtoError::malformed("bad header"))?;
    let an = be_u16(data, 6).ok_or_else(|| ProtoError::malformed("bad header"))?;
    let ns = be_u16(data, 8).ok_or_else(|| ProtoError::malformed("bad header"))?;
    let ar = be_u16(data, 10).ok_or_else(|| ProtoError::malformed("bad header"))?;

    let rcode = (flags & FLAG_RCODE_MASK) as u8;
    let opcode = ((flags & FLAG_OPCODE_MASK) >> 11) as u8;
    let truncated = (flags & FLAG_TC) != 0;
    let rd = (flags & FLAG_RD) != 0;
    let ra = (flags & FLAG_RA) != 0;

    let mut pos = 12usize;

    // ---- question 段 ----
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (name, np) = decode_name(data, pos)?;
        pos = np;
        if pos + 4 > data.len() {
            return Err(ProtoError::truncated("truncated question section"));
        }
        let qtype = be_u16(data, pos).ok_or_else(|| ProtoError::truncated("truncated question"))?;
        let qclass =
            be_u16(data, pos + 2).ok_or_else(|| ProtoError::truncated("truncated question"))?;
        pos += 4;
        questions.push(Question {
            name,
            qtype,
            qclass,
        });
    }

    // ---- answer / authority / additional 三段 ----
    let mut answers = Vec::new();
    let mut authority = Vec::new();
    let mut additional = Vec::new();

    parse_section(data, &mut pos, an, &mut answers)?;
    parse_section(data, &mut pos, ns, &mut authority)?;
    parse_section(data, &mut pos, ar, &mut additional)?;

    Ok(Message {
        id,
        flags,
        qd,
        an,
        ns,
        ar,
        rcode,
        opcode,
        truncated,
        ra,
        rd,
        questions,
        answers,
        authority,
        additional,
    })
}

fn parse_section(
    data: &[u8],
    pos: &mut usize,
    count: u16,
    out: &mut Vec<ResourceRecord>,
) -> ProtoResult<()> {
    for _ in 0..count {
        let (name, np) = decode_name(data, *pos)?;
        *pos = np;
        // RR 头固定 10 字节。
        if *pos + 10 > data.len() {
            return Err(ProtoError::truncated("truncated RR header"));
        }
        let rtype = be_u16(data, *pos).ok_or_else(|| ProtoError::truncated("truncated RR hdr"))?;
        let rclass =
            be_u16(data, *pos + 2).ok_or_else(|| ProtoError::truncated("truncated RR hdr"))?;
        let ttl =
            be_u32(data, *pos + 4).ok_or_else(|| ProtoError::truncated("truncated RR hdr"))?;
        let rdlen =
            be_u16(data, *pos + 8).ok_or_else(|| ProtoError::truncated("truncated RR hdr"))?;
        *pos += 10;

        if rtype == TYPE_OPT {
            if *pos + rdlen as usize > data.len() {
                return Err(ProtoError::truncated("truncated OPT rdata"));
            }
            *pos += rdlen as usize;
            continue;
        }

        if *pos + rdlen as usize > data.len() {
            return Err(ProtoError::truncated("truncated RR rdata"));
        }
        let value = parse_rdata(data, *pos, rtype, rdlen);
        *pos += rdlen as usize;
        match value {
            Some(rdata) => out.push(ResourceRecord {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            }),
            // 结构化类型长度不符 / 解码异常 → 整条 RR 丢弃，不降级为 hex。
            None => continue,
        }
    }
    Ok(())
}

/// **PERF（查询快路径）**查询包轻量解析 —— 只解 header + 第一个 question，
/// 完全跳过 answer/authority/additional 三段（数据面快路径 `answer_fast` 用不到它们）。
///
/// # 为什么需要它
///
/// `parse_message` 解析**完整**报文：它构造 4 个 `Vec`（questions/answers/
/// authority/additional）并逐条解析所有 RR。但客户端查询包的 an/ns/ar 本应为 0；
/// 恶意查询可把 an/ns/ar 填成 65535 并塞满合法 RR，令快路径在每次命中时做 O(n)
/// 的无用解析（CPU/分配放大面）。标准查询只需要第一个 question 的 name/qtype/qclass。
///
/// # 与 `parse_message` 同口径
///
/// 同样要求 `data.len() >= 12`、`be_u16` 读 header、question 名用同一个
/// [`decode_name`]（含压缩指针/边界校验）、`pos + 4 <= data.len()`。差异：不构造
/// 4 个 Vec、不解析任何 RR、只接受恰好一个 question 的标准查询。非标准查询
/// （`qd != 1`）返回 `None`，调用方降级到完整 `parse_message`，语义逐字不变。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryOnly {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[inline]
pub fn parse_query_only(data: &[u8]) -> Option<QueryOnly> {
    if data.len() < 12 {
        return None;
    }
    let qd = be_u16(data, 4)?;
    if qd != 1 {
        return None;
    }
    let (name, np) = decode_name(data, 12).ok()?;
    if np + 4 > data.len() {
        return None;
    }
    let qtype = be_u16(data, np)?;
    let qclass = be_u16(data, np + 2)?;
    Some(QueryOnly {
        name,
        qtype,
        qclass,
    })
}

#[cfg(test)]
mod tests_query_only {
    use super::*;
    use crate::query::build_query;

    /// 轻量解析与完整解析在标准查询上必须逐字段一致。
    #[test]
    fn parse_query_only_matches_parse_message() {
        for (name, qtype) in [
            ("example.com", TYPE_A),
            ("a.b.c.d.example.org", TYPE_AAAA),
            ("WWW.Example.COM", TYPE_A),
        ] {
            let (raw, _id) = build_query(name, qtype, None, false, None, None, false).unwrap();
            let full = parse_message(&raw).unwrap();
            let q = full.questions.first().unwrap();
            let light = parse_query_only(&raw).unwrap();
            assert_eq!(light.name, q.name, "name {}", name);
            assert_eq!(light.qtype, q.qtype, "qtype {}", name);
            assert_eq!(light.qclass, q.qclass, "qclass {}", name);
        }
    }

    /// 非标准查询（qd=0 / 截断 / qd=2）必须返回 None，让调用方降级。
    #[test]
    fn parse_query_only_rejects_nonstandard() {
        assert!(parse_query_only(&[]).is_none());
        assert!(parse_query_only(&[0u8; 11]).is_none());
        let mut raw = vec![0u8; 12];
        raw[5] = 0; // qd=0
        assert!(parse_query_only(&raw).is_none());
        let mut raw2 = vec![0u8; 12];
        raw2[5] = 2; // qd=2
        assert!(parse_query_only(&raw2).is_none());
    }

    /// 回归场景：question 后塞入大量合法 RR（an/ns/ar 伪造为大值）时，
    /// 轻量解析仍只看第一个 question，不与 answer 段解析耦合。
    #[test]
    fn parse_query_only_ignores_answer_sections() {
        let (mut raw, _id) =
            build_query("example.com", TYPE_A, None, false, None, None, false).unwrap();
        // an=1 + 一条合法 A RR（rdlen=4）。
        raw[7] = 1;
        raw.extend_from_slice(
            b"\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01",
        );
        let light = parse_query_only(&raw).unwrap();
        assert_eq!(light.name, "example.com");
        assert_eq!(light.qtype, TYPE_A);
        assert_eq!(light.qclass, 1);
    }
}
