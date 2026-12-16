// 确定性 fuzz：伪随机字节流轰炸报文解析入口，断言不 panic。
use ebpdns_proto::edns::question_edns_info;
use ebpdns_proto::message::parse_message;

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn fuzz_parse_message_never_panics() {
    let mut s = 0x9E3779B97F4A7C15u64;
    for _ in 0..200_000 {
        let len = (xorshift(&mut s) % 300) as usize;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push((xorshift(&mut s) & 0xff) as u8);
        }
        // 一半概率把头部伪造成"看起来像正常查询"（qd=1），以深入 question/RR 解析路径。
        if len >= 12 && (xorshift(&mut s) & 1) == 0 {
            buf[2] = 0x01; // RD=1, QR=0, opcode=0
            buf[4] = 0;
            buf[5] = 1; // qd=1
        }
        let _ = parse_message(&buf);
        let _ = question_edns_info(&buf);
    }
}

#[test]
fn fuzz_structured_adversarial_never_panics() {
    let mut s = 0xDEADBEEFCAFEBABEu64;
    // 构造 qd=1 + an/ns/ar 很大的报文，question 后塞随机 RR 字节
    for _ in 0..100_000 {
        let rr_count = (xorshift(&mut s) % 40) as u16;
        let mut buf = vec![0u8; 12];
        buf[0] = 1;
        buf[1] = 2;
        buf[2] = 0x01;
        buf[4] = 0;
        buf[5] = 1;
        buf[6] = (rr_count >> 8) as u8;
        buf[7] = rr_count as u8; // an
        buf[8] = (rr_count >> 8) as u8;
        buf[9] = rr_count as u8; // ns
        buf[10] = (rr_count >> 8) as u8;
        buf[11] = rr_count as u8; // ar
                                  // question: \x03www\x07example\x03com\x00 + A + IN
        buf.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
        for _ in 0..(xorshift(&mut s) % 500) {
            buf.push((xorshift(&mut s) & 0xff) as u8);
        }
        let _ = parse_message(&buf);
        let _ = question_edns_info(&buf);
    }
}
