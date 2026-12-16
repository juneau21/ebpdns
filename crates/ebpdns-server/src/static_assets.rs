//! 静态资源服务：对齐 api.py `_serve_static`。
//!
//! - `embed-frontend` feature：用 rust-embed 把 `web/dist` 编译进二进制（发布用）；
//! - feature 未开：从磁盘 `web_root` 路径读（开发期，trunk 产出 web/dist 后指向它）；
//! - SPA：未知非 API 路径回退 `index.html`；
//! - 防目录穿越：realpath 校验必须落在根内；文件上限 10MB；正确 MIME；
//!   安全响应头 + 禁缓存。

use std::path::{Path, PathBuf};

// 这两个导入只服务磁盘分支（`serve_disk_file`，仅在
// `not(embed-frontend)` 时编译）→ 精确门禁，开启 feature 的发布构建零告警。
#[cfg(not(feature = "embed-frontend"))]
use std::fs::File;
#[cfg(not(feature = "embed-frontend"))]
use std::io::Read;

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderMap, Response, StatusCode, Uri};
use flate2::write::GzEncoder;
use flate2::Compression;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde_json::json;

/// 压缩结果缓存：同一份静态资源只压缩一次，之后所有客户端直接复用压缩字节。
///
/// 发布构建的 `web/dist` 是编译期内嵌且不可变，因此以资源名为键不会失效；磁盘
/// 分支由调用方在文件被换掉时仍用同一路径键，最坏情况只是多留一份早期压缩副本
/// （白名单固定 7 个文件，上界可控）。
static GZIP_CACHE: Lazy<Mutex<HashMap<String, Arc<Vec<u8>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// 取一段 coding 参数的权重（缺省 1，非法/越界按 0 处理 → 拒绝压缩）。
///
/// RFC 9110 §5.6.6：参数名大小写不敏感（`q` 与 `Q` 同义）；权重值章节：qvalue
/// 必须落在 `0..=1`。空值、非数字、越界值都不是合法偏好，按最保守的 0 处理。
fn coding_q(params: &[&str]) -> f64 {
    let mut q = None;
    for param in params {
        let param = param.trim();
        if let Some((name, value)) = param.split_once('=') {
            if name.trim().eq_ignore_ascii_case("q") {
                q = Some(match value.trim().parse::<f64>() {
                    Ok(v) if (0.0..=1.0).contains(&v) => v,
                    _ => 0.0,
                });
            }
        }
    }
    q.unwrap_or(1.0)
}

/// 客户端是否声明接受 gzip（`q=0` 视为拒绝）。
///
/// RFC 9110 的编码偏好按具体编码优先、通配符兜底：显式的 `gzip;q=0` 必须压过
/// 同报文里的 `*`。同一编码在报文里出现多次时取最小权重，于是显式的
/// `gzip;q=0` 也压过同名的裸 `gzip`（后者权重缺省为 1），不会被覆盖成接受。
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut explicit: Option<f64> = None;
    let mut wildcard: Option<f64> = None;
    for v in headers.get_all(header::ACCEPT_ENCODING).iter() {
        let Ok(text) = v.to_str() else { continue };
        for part in text.split(',') {
            let mut it = part.trim().split(';');
            let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let params: Vec<&str> = it.collect();
            let q = coding_q(&params);
            match name.as_str() {
                "gzip" => explicit = Some(explicit.map_or(q, |e| e.min(q))),
                "*" => wildcard = Some(wildcard.map_or(q, |w| w.min(q))),
                _ => {}
            }
        }
    }
    explicit.or(wildcard).is_some_and(|q| q > 0.0)
}

/// 只有值得压缩的类型才压缩（文本/脚本/样式/wasm）；小文件不值得多一次内存拷贝。
fn gzip_worthy(key: &str, len: usize) -> bool {
    if len < 1024 {
        return false;
    }
    matches!(
        Path::new(key)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "html" | "js" | "css" | "svg" | "wasm" | "json"
    )
}

/// 取（或首次生成）资源的 gzip 表示；压缩后反而更大则回退未压缩响应。
fn gzip_cached(key: &str, body: &[u8]) -> Option<Arc<Vec<u8>>> {
    if let Some(v) = GZIP_CACHE.lock().get(key) {
        return Some(Arc::clone(v));
    }
    let mut enc = GzEncoder::new(Vec::with_capacity(body.len() / 3), Compression::fast());
    enc.write_all(body).ok()?;
    let packed = enc.finish().ok()?;
    if packed.len() >= body.len() {
        return None;
    }
    let arc = Arc::new(packed);
    GZIP_CACHE.lock().insert(key.to_string(), Arc::clone(&arc));
    Some(arc)
}

/// 文件大小上限（对齐 _serve_static 10MB）。
const MAX_FILE: usize = 10 * 1024 * 1024;

/// 静态兜底**白名单**（仅 web/dist 产物）。
///
/// 任意存在的文件（如 `/etc/ebpdns/config.json`，内含明文 token）都可被无认证读取。
/// 现在只允许交付清单里的 6 个前端文件 + `boot.js`；其余路径：
/// * 带扩展名（像资源）⇒ 404；
/// * 不带扩展名 ⇒ SPA 回退 `index.html`（不会读任意文件）。
const STATIC_ALLOWED: &[&str] = &[
    "index.html",
    "app.js",
    "app_bg.wasm",
    "style.css",
    "echarts.min.js",
    "favicon.svg",
    "boot.js",
];

/// 是否在静态白名单内（仅接受扁平文件名；子目录/穿越一律拒绝）。
fn static_allowlisted(path: &str) -> bool {
    !path.is_empty() && !path.contains("..") && STATIC_ALLOWED.contains(&path)
}

/// rust-embed 嵌入前端（仅 embed-frontend feature）。指向 trunk 产出的 web/dist。
#[cfg(feature = "embed-frontend")]
#[derive(rust_embed::RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
struct EmbeddedAssets;

/// MIME 映射（对齐 api.py `_STATIC_MIME`）。
fn mime_of(path: &str) -> &'static str {
    match Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

/// 带静态安全头的响应构造。
fn build_response(status: StatusCode, ctype: &str, body: Vec<u8>) -> Response<Body> {
    build_response_gz(status, ctype, body, None)
}

/// 支持 gzip 的响应构造：调用方已经完成内容协商并给出压缩字节。
fn build_response_gz(
    status: StatusCode,
    ctype: &str,
    body: Vec<u8>,
    gzip: Option<Arc<Vec<u8>>>,
) -> Response<Body> {
    let mut resp = Response::new(Body::from(gzip.as_ref().map_or(body, |v| (**v).clone())));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        ctype
            .parse()
            .unwrap_or_else(|_| "text/plain".parse().unwrap()),
    );
    h.insert(
        header::CACHE_CONTROL,
        "no-cache, no-store, must-revalidate".parse().unwrap(),
    );
    h.insert("Pragma", "no-cache".parse().unwrap());
    h.insert("Expires", "0".parse().unwrap());
    h.insert("X-Frame-Options", "DENY".parse().unwrap());
    if let Ok(v) = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'sha256-WCyvrIk+wQwbjGhSN7mBzNCHlj+fGMgf09FweWH49jc=' 'sha256-i7/6FEFK9T26L7i9zqv+VzILMxS6AQpjwbM0f/0dEPE='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'".parse()
    {
        h.insert("Content-Security-Policy", v);
    }
    h.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
    h.insert("Referrer-Policy", "no-referrer".parse().unwrap());
    // 两种表示都声明 Vary：压缩/未压缩共用同一 URI，缓存必须按 Accept-Encoding 区分。
    h.insert(header::VARY, "Accept-Encoding".parse().unwrap());
    if gzip.is_some() {
        h.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
    }
    resp
}

/// 文件长度是否超限（严格 `>`，与 Python `size > 10*1024*1024` 一致：恰好 10MB 放行）。
fn over_limit(len: u64) -> bool {
    len > MAX_FILE as u64
}

fn err(status: StatusCode, msg: &str) -> Response<Body> {
    build_response(
        status,
        "application/json",
        serde_json::to_vec(&json!({"error": msg})).unwrap_or_default(),
    )
}

/// 读取一个静态文件。`uri_path` 已去除前导 `/`；`web_root` 为磁盘根（feature 未开时）。
///
/// `web_root` 只在 `not(embed-frontend)` 分支使用；开启 feature 时
/// 它是未使用参数 → 用 `cfg_attr` 精确 allow，保证**两种构建都零告警**。
#[cfg_attr(feature = "embed-frontend", allow(unused_variables))]
pub async fn serve(uri: &Uri, web_root: &Option<PathBuf>) -> Response<Body> {
    serve_with_headers(uri, &HeaderMap::new(), web_root).await
}

/// 带请求头的静态资源入口：仅本入口做 gzip 内容协商，既有 `serve` 保持同样签名
/// （测试/内部调用不声明 Accept-Encoding，始终返回未压缩字节）。
// 两个互斥 cfg 分支（embed / disk）对 `return` 的可达性判定相反：
// 对另一分支而言是早退、对本分支而言是尾表达式，故在此统一豁免该项 lint。
#[allow(clippy::needless_return)]
#[cfg_attr(feature = "embed-frontend", allow(unused_variables))]
pub async fn serve_with_headers(
    uri: &Uri,
    headers: &HeaderMap,
    web_root: &Option<PathBuf>,
) -> Response<Body> {
    let path = uri.path().trim_start_matches('/');
    let gzip_ok = accepts_gzip(headers);
    // 磁盘分支（未开 embed-frontend）不用本闭包，避免默认构建的 unused 告警。
    #[allow(unused_variables)]
    let gz = |key: &str, body: &[u8]| {
        if gzip_ok && gzip_worthy(key, body.len()) {
            gzip_cached(key, body)
        } else {
            None
        }
    };

    // ---- embed 路径（feature 开）----
    #[cfg(feature = "embed-frontend")]
    {
        // `PathBuf::to_string_lossy()` 拼接，Windows 上产出 `assets\x.js` →
        // 与嵌入表里的 `assets/x.js` 不匹配 → 子目录资源 404。
        let key = match normalize_embed_key(path) {
            Some(k) => k,
            None => return err(StatusCode::FORBIDDEN, "forbidden"),
        };
        // 白名单之外的路径不查嵌入表（防"任意文件读"形态）。
        if !key.is_empty() && !static_allowlisted(&key) {
            if looks_like_asset(&key) {
                return err(StatusCode::NOT_FOUND, "not found");
            }
            if let Some(idx) = EmbeddedAssets::get("index.html") {
                return build_response_gz(
                    StatusCode::OK,
                    "text/html; charset=utf-8",
                    idx.data.to_vec(),
                    gz("index.html", &idx.data),
                );
            }
            return err(StatusCode::NOT_FOUND, "not found");
        }
        match EmbeddedAssets::get(&key) {
            Some(file) => {
                // 10MB 上限必须在读入前判定（`file.data` 是嵌入的 `Cow<'static, [u8]>`，
                // 无需 to_vec 即可取长度）。
                let len = file.data.len() as u64;
                if over_limit(len) {
                    return err(StatusCode::PAYLOAD_TOO_LARGE, "file too large (max 10MB)");
                }
                return build_response_gz(
                    StatusCode::OK,
                    mime_of(&key),
                    file.data.to_vec(),
                    gz(&key, &file.data),
                );
            }
            None => {
                // SPA fallback：非静态资源请求回退 index.html。
                if !looks_like_asset(&key) {
                    if let Some(idx) = EmbeddedAssets::get("index.html") {
                        return build_response_gz(
                            StatusCode::OK,
                            "text/html; charset=utf-8",
                            idx.data.to_vec(),
                            gz("index.html", &idx.data),
                        );
                    }
                }
                return err(StatusCode::NOT_FOUND, "not found");
            }
        }
    }

    // ---- 磁盘路径（feature 未开）----
    #[cfg(not(feature = "embed-frontend"))]
    {
        let Some(root) = web_root.as_ref() else {
            return err(StatusCode::NOT_FOUND, "not found");
        };
        let root_real = match std::fs::canonicalize(root) {
            Ok(r) => r,
            Err(_) => return err(StatusCode::NOT_FOUND, "not found"),
        };

        // 白名单闸门（`web_root="/"` 时任意文件读的根因）。
        // `..` 一律 403；白名单之外：像资源 → 404，不像资源 → SPA 回退 index.html。
        if path.contains("..") {
            return err(StatusCode::FORBIDDEN, "forbidden");
        }
        if !path.is_empty() && !static_allowlisted(path) {
            if looks_like_asset(path) {
                return err(StatusCode::NOT_FOUND, "not found");
            }
            let idx = root_real.join("index.html");
            return serve_disk_file_gz(&idx, gzip_ok)
                .unwrap_or_else(|| err(StatusCode::NOT_FOUND, "not found"));
        }

        // `/`（空 path）或目录请求：直接回退 index.html（SPA 入口）。
        if path.is_empty() {
            let idx = root_real.join("index.html");
            return serve_disk_file_gz(&idx, gzip_ok)
                .unwrap_or_else(|| err(StatusCode::NOT_FOUND, "not found"));
        }

        // 目录穿越防护：join 后 canonicalize 必须落在 root 内。
        let target = root_real.join(path);
        let target_real = match std::fs::canonicalize(&target) {
            Ok(t) => t,
            Err(_) => {
                // 文件不存在：SPA fallback（非资源请求回退 index.html）。
                if looks_like_asset(path) {
                    return err(StatusCode::NOT_FOUND, "not found");
                }
                let idx = root_real.join("index.html");
                return serve_disk_file_gz(&idx, gzip_ok)
                    .unwrap_or_else(|| err(StatusCode::NOT_FOUND, "not found"));
            }
        };
        if !target_real.starts_with(&root_real) {
            return err(StatusCode::FORBIDDEN, "forbidden");
        }
        // 命中的是目录（如 /dashboard）：回退 index.html。
        if target_real.is_dir() {
            let idx = target_real.join("index.html");
            return serve_disk_file_gz(&idx, gzip_ok)
                .unwrap_or_else(|| err(StatusCode::NOT_FOUND, "not found"));
        }
        serve_disk_file_gz(&target_real, gzip_ok)
            .unwrap_or_else(|| err(StatusCode::NOT_FOUND, "not found"))
    }
}

/// 读单个磁盘文件（≤10MB）。
///
/// F28/TOC 加固：**先 open 再 fstat 复核**，而不是 `canonicalize()` →
/// `metadata()` → `read()`（三段式之间存在符号链接被替换、文件被换成 FIFO/设备
/// 文件、体积在被替换后膨胀的 TOCTOU 窗口）：
/// 1. `open` 拿到的 fd 指向解析后的最终对象，后续读取不再受路径重定向影响；
/// 2. 打开后用同一个 fd `metadata()` 复核「是常规文件」+「≤10MB」，超限直接 413
/// **不读入**（对齐 Python：先 fstat 判 size 再 read）；
/// 3. 按 `take(MAX_FILE+1)` 有界读取，即使文件在 fstat 后被追加也不会把内存读爆；
/// 4. 读到的字节数与 fstat 结果不一致（写入期间被改写/截断）→ 视为不可信，按 404 处理。
///
/// 只在 `not(embed-frontend)` 的磁盘分支被调用 → 精确门禁，
/// 开启 `embed-frontend`（发布构建）时不再产生 `function is never used` 告警。
#[cfg(not(feature = "embed-frontend"))]
#[allow(dead_code)] // 仅测试用；生产磁盘分支直接走 `serve_disk_file_gz`
fn serve_disk_file(path: &Path) -> Option<Response<Body>> {
    serve_disk_file_gz(path, false)
}

#[cfg(not(feature = "embed-frontend"))]
fn serve_disk_file_gz(path: &Path, gzip_ok: bool) -> Option<Response<Body>> {
    let mut f = File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    // 常规文件校验（排除目录、FIFO、字符/块设备、socket）。
    if !meta.is_file() {
        return None;
    }
    if over_limit(meta.len()) {
        return Some(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file too large (max 10MB)",
        ));
    }
    let expected = meta.len() as usize;
    let mut body: Vec<u8> = Vec::with_capacity(expected);
    // 有界读取：最多多读 1 字节即可判定“被追加/超限”。
    if std::io::Read::by_ref(&mut f)
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut body)
        .is_err()
    {
        return None;
    }
    if over_limit(body.len() as u64) {
        return Some(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file too large (max 10MB)",
        ));
    }
    if body.len() != expected {
        // 读取期间文件被改写/截断：fail-closed。
        return None;
    }
    let key = path.to_string_lossy();
    let packed = if gzip_ok && gzip_worthy(&key, body.len()) {
        gzip_cached(&key, &body)
    } else {
        None
    };
    Some(build_response_gz(
        StatusCode::OK,
        mime_of(&key),
        body,
        packed,
    ))
}

/// 路径规范化（embed 用）：按 `/` 与 `\` 切分，统一产出 `/` 分隔的 rust-embed key。
///
/// 与嵌入表 `assets/x.js` 不匹配（子目录资源 404）。
///
/// fail-closed 规则（返回 `None` → 403）：
/// - `..` 段（目录穿越，包括 `a/../..` 这类真能上跳的形态）；
/// - 含 NUL / 控制字符的段；
/// - `C:` 这类盘符前缀（绝对路径伪装）。
/// 其余前导 `/`、重复 `/`、`\`、`.` 段一律吸收为规范相对 key（`/etc/passwd`
/// → `etc/passwd`，永远落在静态根内）。
/// 归一 embed key：统一 `/` 分隔、拒绝穿越与非法字符。
///
/// **返回值语义**`None` = 该路径**被拒绝**（控制字符 / `..` / `:` 等 → 403 fail-closed）；
/// `Some("")` = 空/根路径（`/`、`//`、`/.`）→ 交由调用方的查表 miss + SPA 回退处理
/// （回退 `index.html`）。
///
/// 既有缺陷：早期实现在此处把「归一后为空」也判成 `None` → 访问 `/` 直接 403
/// `{"error":"forbidden"}`（控制台首页打不开）。根路径必须走 SPA 回退，不能 fail-closed。
///
/// 本函数只在 `embed-frontend` 构建路径与测试里使用 ——
/// 不加 cfg 会让 `cargo build`（未开 feature，例如 `cargo test --workspace`）
/// 报 `function is never used`。用 `any(feature, test)` 精确门禁，两种构建都零告警。
#[cfg(any(feature = "embed-frontend", test))]
fn normalize_embed_key(path: &str) -> Option<String> {
    if path.contains('\0') {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if seg
            .chars()
            .any(|c| c.is_control() || c == ':' || c == '<' || c == '>' || c == '"' || c == '|')
        {
            return None;
        }
        segs.push(seg);
    }
    // 注意：不做 `segs.is_empty() → None`。空 key 是合法的「根路径」语义，
    // 由调用方的 `EmbeddedAssets::get("")` miss 后回退 index.html。
    Some(segs.join("/"))
}

/// 是否像静态资源（带扩展名）——决定 SPA fallback。
fn looks_like_asset(path: &str) -> bool {
    !path.is_empty() && Path::new(path).extension().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "embed-frontend"))]
    use axum::body::to_bytes;
    use flate2::read::GzDecoder;
    use std::io::Read;

    /// gzip 内容协商：压缩字节必须能还原原文，且带正确的 `Content-Encoding`/`Vary`；
    /// 没有 `Accept-Encoding` 时仍回未压缩响应。
    #[test]
    fn gzip_static_response_roundtrip() {
        let body = vec![b'x'; 4096];
        let packed = gzip_cached("gzip-test.js", &body).expect("大文本资源必须值得压缩");
        let resp = build_response_gz(
            StatusCode::OK,
            "application/javascript",
            body.clone(),
            Some(Arc::clone(&packed)),
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(resp.headers().get(header::VARY).unwrap(), "Accept-Encoding");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/javascript"
        );
        // 安全头不得因压缩丢失。
        assert!(resp.headers().contains_key("content-security-policy"));

        let mut plain = Vec::new();
        GzDecoder::new(&packed[..]).read_to_end(&mut plain).unwrap();
        assert_eq!(plain, body);
        // 缓存命中返回同一份压缩字节（不重复压缩）。
        assert!(Arc::ptr_eq(
            &packed,
            &gzip_cached("gzip-test.js", &body).unwrap()
        ));

        let raw = build_response(StatusCode::OK, "application/javascript", body);
        assert!(raw.headers().get(header::CONTENT_ENCODING).is_none());
        // 未压缩表示也必须声明 Vary，避免缓存把身份编码结果给 gzip 客户端。
        assert_eq!(hdr_str(&raw, "Vary"), "Accept-Encoding");
        assert!(!accepts_gzip(&HeaderMap::new()));
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, "br, gzip;q=0".parse().unwrap());
        assert!(!accepts_gzip(&h));
        h.insert(header::ACCEPT_ENCODING, "gzip;q=0, *".parse().unwrap());
        assert!(!accepts_gzip(&h), "显式 gzip;q=0 必须压过通配符");
        h.insert(header::ACCEPT_ENCODING, "*".parse().unwrap());
        assert!(accepts_gzip(&h));
        h.insert(header::ACCEPT_ENCODING, "gzip;q=0.5, *".parse().unwrap());
        assert!(accepts_gzip(&h));
        h.insert(header::ACCEPT_ENCODING, "br, gzip".parse().unwrap());
        assert!(accepts_gzip(&h));
    }

    /// q 值边界（暴力测试实测）：参数名大小写不敏感；非法/越界 q 视为拒绝；
    /// 同一编码重复出现取最小权重，显式 q=0 不被同名裸 gzip 覆盖。
    #[test]
    fn gzip_q_value_boundaries() {
        let accepts = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, v.parse().unwrap());
            accepts_gzip(&h)
        };
        // 参数名大小写不敏感：Q=0 必须等同 q=0
        assert!(!accepts("GZIP;Q=0"));
        assert!(!accepts("gzip;Q=0"));
        assert!(accepts("GZIP;Q=0.5"));
        // 非法 / 空 / 越界 q 值一律按拒绝处理，不得回退成缺省 1.0
        assert!(!accepts("gzip;q=abc"));
        assert!(!accepts("gzip;q="));
        assert!(!accepts("gzip;q=1.5"));
        assert!(!accepts("gzip;q=-1"));
        assert!(!accepts("gzip;q=nan"));
        assert!(accepts("gzip;q=0.0001"));
        assert!(accepts("gzip;q=1"));
        // 重复出现取最小：显式拒绝压过同名裸编码
        assert!(!accepts("gzip;q=0, gzip"));
        assert!(!accepts("gzip, gzip;q=0"));
        // 显式偏好仍压过通配符
        assert!(accepts("*;q=0, gzip"));
        assert!(!accepts("*;q=1, gzip;q=0"));
        assert!(!accepts("br, gzip;q=0.0, *;q=0.9"));
    }

    fn hdr_str(resp: &Response<Body>, name: &str) -> String {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }

    /// F28：embed key 必须用 `/` 拼接（Windows 上 `\` 曾导致子目录资源 404）。
    #[test]
    fn embed_key_uses_forward_slash() {
        assert_eq!(
            normalize_embed_key("assets/x.js").as_deref(),
            Some("assets/x.js")
        );
        // Windows 风格分隔符 → 归一为 `/`。
        assert_eq!(
            normalize_embed_key("assets\\x.js").as_deref(),
            Some("assets/x.js")
        );
        assert_eq!(
            normalize_embed_key("assets\\sub\\x.js").as_deref(),
            Some("assets/sub/x.js")
        );
        // 前导/重复分隔符与 `.` 段被吸收。
        assert_eq!(normalize_embed_key("/x.js").as_deref(), Some("x.js"));
        assert_eq!(normalize_embed_key("//a//b.js").as_deref(), Some("a/b.js"));
        assert_eq!(normalize_embed_key("./a/./b.js").as_deref(), Some("a/b.js"));
        // `\` 开头同样按相对 key 处理（绝不产出绝对路径）。
        assert_eq!(normalize_embed_key("\\a\\b.js").as_deref(), Some("a/b.js"));
    }

    /// `..` 目录穿越与畸形路径必须 fail-closed（None → 403），不做“pop 上跳”补偿。
    #[test]
    fn embed_key_rejects_traversal_and_malformed() {
        assert_eq!(normalize_embed_key("../secret"), None);
        assert_eq!(normalize_embed_key("a/../../secret"), None);
        assert_eq!(normalize_embed_key("a\\..\\secret"), None);
        assert_eq!(normalize_embed_key(".."), None);
        assert_eq!(normalize_embed_key("a/.."), None);
        // 空/根路径**不是**拒绝：归一为空字符串，由调用方查表 miss 后回退 index.html
        assert_eq!(normalize_embed_key("").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("/").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("./.").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("a\0b.js"), None);
        assert_eq!(normalize_embed_key("C:/win.js"), None);
        assert_eq!(normalize_embed_key("a\nb.js"), None);
        // 绝对路径被“吸收为根内相对 key”，不会逃出静态根。
        assert_eq!(
            normalize_embed_key("/etc/passwd").as_deref(),
            Some("etc/passwd")
        );
    }

    /// 10MB 边界：严格 `>`（恰好 10MB 放行，与 Python `size > 10*1024*1024` 一致）。
    #[test]
    fn max_file_boundary() {
        assert_eq!(MAX_FILE, 10 * 1024 * 1024);
        assert!(!over_limit(0));
        assert!(!over_limit(MAX_FILE as u64));
        assert!(over_limit(MAX_FILE as u64 + 1));
        assert!(over_limit(u64::MAX));
    }

    /// MIME 表逐项对齐 `_STATIC_MIME`（另含 wasm/json：WASM 前端需要）。
    #[test]
    fn mime_table_matches_python() {
        assert_eq!(mime_of("index.html"), "text/html; charset=utf-8");
        assert_eq!(mime_of("app.js"), "application/javascript; charset=utf-8");
        assert_eq!(mime_of("style.css"), "text/css; charset=utf-8");
        assert_eq!(mime_of("favicon.svg"), "image/svg+xml");
        assert_eq!(mime_of("logo.png"), "image/png");
        assert_eq!(mime_of("favicon.ico"), "image/x-icon");
        assert_eq!(mime_of("app.wasm"), "application/wasm");
        assert_eq!(mime_of("data.json"), "application/json");
        assert_eq!(mime_of("ARCHIVE.TAR"), "application/octet-stream");
        assert_eq!(mime_of("noext"), "application/octet-stream");
        assert_eq!(mime_of("a/b/c.SVG"), "image/svg+xml");
    }

    /// 静态资源响应头逐项对齐 `_serve_static`：禁缓存 + 安全头 + 全量 CSP。
    #[test]
    fn static_headers_match_python() {
        let resp = build_response(StatusCode::OK, "text/html; charset=utf-8", b"hi".to_vec());
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            hdr_str(&resp, "Cache-Control"),
            "no-cache, no-store, must-revalidate"
        );
        assert_eq!(hdr_str(&resp, "Pragma"), "no-cache");
        assert_eq!(hdr_str(&resp, "Expires"), "0");
        assert_eq!(hdr_str(&resp, "X-Frame-Options"), "DENY");
        assert_eq!(hdr_str(&resp, "X-Content-Type-Options"), "nosniff");
        assert_eq!(hdr_str(&resp, "Referrer-Policy"), "no-referrer");
        let csp = hdr_str(&resp, "Content-Security-Policy");
        assert_eq!(
            csp,
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' \
             'sha256-WCyvrIk+wQwbjGhSN7mBzNCHlj+fGMgf09FweWH49jc=' \
             'sha256-i7/6FEFK9T26L7i9zqv+VzILMxS6AQpjwbM0f/0dEPE='; \
             style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
             connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        );
        // 脚本 CSP 不得再含 'unsafe-inline'（内联脚本已外置到 boot.js）。
        assert!(
            !csp.contains("script-src 'self' 'unsafe-inline'"),
            "script-src 不得含 unsafe-inline：{csp}"
        );
        // 与 web/index.html 的 meta CSP 指令集一致（仅 frame-ancestors 只能在响应头投递）。
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("wasm-unsafe-eval"));
    }

    /// CSP 的内联脚本 hash 必须与 `web/index.html` 当前字节一致
    /// （meta 与响应头两处）。任何改动内联脚本字节而忘记更新 hash 的提交都会在此变红。
    #[test]
    fn csp_hashes_match_inline_scripts() {
        fn b64(bytes: &[u8]) -> String {
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for c in bytes.chunks(3) {
                let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
                let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
                out.push(T[((n >> 18) & 63) as usize] as char);
                out.push(T[((n >> 12) & 63) as usize] as char);
                out.push(if c.len() > 1 {
                    T[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if c.len() > 2 {
                    T[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        }
        fn inline_script_hashes(html: &str) -> Vec<String> {
            use sha2::{Digest, Sha256};
            let mut out = Vec::new();
            let mut rest = html;
            while let Some(i) = rest.find("<script") {
                let after = &rest[i + 7..];
                let Some(gt) = after.find('>') else { break };
                let attrs = &after[..gt];
                let body_start = &after[gt + 1..];
                let Some(end) = body_start.find("</script>") else {
                    break;
                };
                let body = &body_start[..end];
                if !attrs.contains("src=") {
                    let mut h = Sha256::new();
                    h.update(body.as_bytes());
                    out.push(format!("sha256-{}", b64(&h.finalize())));
                }
                rest = &body_start[end + 9..];
            }
            out
        }
        let html = include_str!("../../../web/index.html");
        let hashes = inline_script_hashes(html);
        assert_eq!(hashes.len(), 2, "index.html 应有 2 段内联脚本：{hashes:?}");
        let csp = hdr_str(
            &build_response(StatusCode::OK, "text/html", Vec::new()),
            "Content-Security-Policy",
        );
        for h in &hashes {
            assert!(csp.contains(h), "响应头 CSP 缺少内联脚本 hash {h}");
            assert!(html.contains(h), "meta CSP 缺少内联脚本 hash {h}");
        }
        assert!(
            !csp.contains("script-src 'self' 'unsafe-inline'"),
            "script-src 不得回退到 unsafe-inline"
        );
    }

    /// 静态白名单只放行 web/dist 产物；任意路径/敏感文件拒绝。
    #[test]
    fn static_whitelist_blocks_arbitrary_files() {
        for ok in [
            "index.html",
            "app.js",
            "app_bg.wasm",
            "style.css",
            "echarts.min.js",
            "favicon.svg",
            "boot.js",
        ] {
            assert!(static_allowlisted(ok), "{ok} 应在白名单");
        }
        for bad in [
            "etc/passwd",
            "etc/ebpdns/config.json",
            "../config.json",
            "a/../../etc/passwd",
            "subdir/app.js",
            "",
        ] {
            assert!(!static_allowlisted(bad), "{bad} 必须拒绝");
        }
    }

    /// `web_root="/"` 下请求 `/etc/passwd` 不得读出文件 —— 走 SPA
    /// 兜底（目录下没有 index.html → 404），绝不返回 /etc/passwd 内容。
    #[cfg(not(feature = "embed-frontend"))]
    #[tokio::test]
    async fn disk_root_slash_cannot_read_arbitrary_files() {
        let resp = serve(&Uri::from_static("/etc/passwd"), &Some(PathBuf::from("/"))).await;
        assert!(
            resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::FORBIDDEN,
            "根目录静态兜底不得读取任意文件，实际 {}",
            resp.status()
        );
        let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("root:x:") && !text.contains("root:*:"),
            "不得返回 /etc/passwd 内容"
        );
        // 穿越路径必须 403。
        let resp = serve(
            &Uri::from_static("/static/../../etc/passwd"),
            &Some(PathBuf::from("/")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// 回归：`/`（根路径）必须走 SPA 回退返回首页，而不是 403 forbidden。
    ///
    /// 既有缺陷：`normalize_embed_key` 把「归一后为空」判成 `None` → 首页
    /// 直接 `{"error":"forbidden"}`（控制台打不开）。空 key 属合法的根路径语义。
    #[test]
    fn root_path_normalizes_to_empty_not_rejected() {
        assert_eq!(normalize_embed_key("").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("/").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("//").as_deref(), Some(""));
        assert_eq!(normalize_embed_key("/./").as_deref(), Some(""));
        assert_eq!(
            normalize_embed_key("assets\\x.js").as_deref(),
            Some("assets/x.js")
        );
        // 仍需 fail-closed 的形态。
        assert!(normalize_embed_key("..").is_none());
        assert!(normalize_embed_key("/a/../../b").is_none());
        assert!(normalize_embed_key("C:/windows").is_none());
        assert!(normalize_embed_key("a\0b").is_none());
    }

    #[cfg(feature = "embed-frontend")]
    #[tokio::test]
    async fn root_path_serves_index_html() {
        let resp = serve(&Uri::from_static("/"), &None).await;
        assert_eq!(resp.status(), StatusCode::OK, "根路径必须 200（SPA 首页）");
        assert_eq!(hdr_str(&resp, "Content-Type"), "text/html; charset=utf-8");
    }

    /// 错误分支也带安全头（JSON 错误体）。
    #[test]
    fn error_response_has_security_headers() {
        let resp = err(StatusCode::NOT_FOUND, "not found");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(hdr_str(&resp, "Content-Type"), "application/json");
        assert_eq!(hdr_str(&resp, "X-Frame-Options"), "DENY");
    }

    /// 磁盘路径：正常文件可读、超限 413、目录/缺失返回 None（SPA 由调用方兜底）。
    ///
    /// 与 [`serve_disk_file`] 同样的门禁：该函数在 `embed-frontend` 构建下不编译，
    /// 因此本用例也随之 `cfg`（否则 `cargo test --features embed-frontend` 编译失败）。
    #[cfg(not(feature = "embed-frontend"))]
    #[tokio::test]
    async fn disk_file_read_size_and_regular_file_check() {
        let dir = std::env::temp_dir().join(format!("ebpdns-static-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let small = dir.join("small.js");
        std::fs::write(&small, b"console.log(1)").expect("write small");

        let resp = serve_disk_file(&small).expect("small file served");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            hdr_str(&resp, "Content-Type"),
            "application/javascript; charset=utf-8"
        );
        let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        assert_eq!(body.as_ref(), b"console.log(1)");

        // 目录不是常规文件 → None。
        assert!(serve_disk_file(&dir).is_none());
        // 不存在 → None。
        assert!(serve_disk_file(&dir.join("nope.js")).is_none());

        // 超限文件（稀疏文件，不实际占盘）→ 413，且不整体读入。
        let big = dir.join("big.js");
        let f = File::create(&big).expect("create big");
        f.set_len(MAX_FILE as u64 + 1).expect("set_len");
        drop(f);
        let resp = serve_disk_file(&big).expect("413 response");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 恰好 10MB（稀疏）→ 放行（边界对齐 Python `>`）。
        let exact = dir.join("exact.js");
        let f = File::create(&exact).expect("create exact");
        f.set_len(MAX_FILE as u64).expect("set_len");
        drop(f);
        let resp = serve_disk_file(&exact).expect("exact-size file served");
        assert_eq!(resp.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 磁盘路径 SPA：`/` 回退 index.html，带扩展名的缺失资源 404。
    #[tokio::test]
    async fn disk_root_serves_index_and_missing_asset_404() {
        let dir = std::env::temp_dir().join(format!("ebpdns-static-spa-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("index.html"), b"<html></html>").expect("write index");
        let root = Some(dir.clone());

        let resp = serve(&Uri::from_static("/"), &root).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hdr_str(&resp, "Content-Type"), "text/html; charset=utf-8");

        // SPA：无扩展名未知路径 → index.html。
        let resp = serve(&Uri::from_static("/dashboard"), &root).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 带扩展名的缺失资源 → 404。
        let resp = serve(&Uri::from_static("/missing.js"), &root).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // 无 web_root → 404（仅嵌入资源模式）。
        let resp = serve(&Uri::from_static("/index.html"), &None).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
