//! 性能量化：parse_message 全量解析 vs parse_query_only 轻量解析。
use ebpdns_proto::constants::TYPE_A;
use ebpdns_proto::message::{parse_message, parse_query_only};
use ebpdns_proto::query::build_query;
use std::time::Instant;

fn bench<F: FnMut()>(label: &str, iters: u64, mut f: F) {
    // warmup
    for _ in 0..1_000 {
        f();
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let dt = t0.elapsed();
    let ns = dt.as_nanos() as f64 / iters as f64;
    println!(
        "{label:48} {:>10.1} ns/op  {:>10.2} M ops/s",
        ns,
        1000.0 / ns
    );
}

fn main() {
    // 场景 1：正常单问题查询（an/ns/ar=0）
    let (raw, _) = build_query("example.com", TYPE_A, None, false, None, None, false).unwrap();
    println!("=== 场景1：正常单问题查询 (len={}) ===", raw.len());
    bench("parse_message (全量)", 2_000_000, || {
        let _ = parse_message(&raw);
    });
    bench("parse_query_only (轻量)", 2_000_000, || {
        let _ = parse_query_only(&raw);
    });

    // 场景 2：恶意查询 — question 后塞 200 条合法 A RR，an=200
    let (mut evil, _) = build_query("example.com", TYPE_A, None, false, None, None, false).unwrap();
    evil[7] = 200; // an=200
    let rr = b"\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01";
    for _ in 0..200 {
        evil.extend_from_slice(rr);
    }
    println!("=== 场景2：恶意 an=200 RR 查询 (len={}) ===", evil.len());
    bench("parse_message (全量-解析200条RR)", 200_000, || {
        let _ = parse_message(&evil);
    });
    bench("parse_query_only (轻量-跳过RR)", 2_000_000, || {
        let _ = parse_query_only(&evil);
    });
}
