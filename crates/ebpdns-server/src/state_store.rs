//! `state/` 单目录 + **两阶段提交（TPC）**的统一持久化层。
//!
//! ## 为什么需要它（实测的碎片化）
//!
//!的持久化是**四份各自独立的"原子写"实现**，它们互不知道对方是否成功：
//!
//! | 文件 | 实现 | 位置 |
//! |---|---|---|
//! | `config.json` | `atomic_write_json` → `atomic_write_bytes`（tmp+fsync+rename+dirfsync） | `ebpdns-server/src/api.rs:4259/4273` |
//! | `rules_local.json` | `save_local_rules`（tmp+fsync+rename+dirfsync） | `ebpdns-server/src/rules_admin.rs:183` |
//! | `rules_sub.json` | `atomic_write_stream` / `atomic_write` | `ebpdns-server/src/subscribe.rs:739/933` |
//! | `config.json`（启动期/CLI） | `write_json_atomic`（**同一套逻辑的第二份拷贝**） | `ebpdns/src/main.rs:2637` |
//!
//! 上表的四步协议（以及另外 5 处实现）已全部收敛到
//! `crates/ebpdns-fs/src/lib.rs` 的 [`ebpdns_fs::atomic_write_with`]；本模块只保留
//! **两阶段提交**的步骤/顺序与 `<part>.<rev>.tmp` 命名，底层 `fsync/rename` 不再自有实现。
//!
//! 每个文件**单独**是崩溃安全的，但**跨文件没有事务**`PUT /api/config` 的顺序是
//! 「写 `config.json` → 改内存 → 写规则文件」（`api.rs:485-533`），进程若在两次写之间
//! `kill -9`，磁盘上就是**新一代 `config.json` + 早期一代规则文件**—— 一个**撕裂的世代**。
//!只能用"失败后按原始字节回滚"来事后补救（`orig_bytes`，`api.rs:472-521`），
//! 而**崩溃**根本没有回滚的机会。
//!
//! ## 目录布局（**跨目录**是常态，不是特例）
//!
//! 路径约定：`config.json` **保持 `/etc/ebpdns/config.json` 原路径**
//! （运维习惯、文档、清单门禁都不变），而 `commit.json` + `history/` 放
//! `state/`（默认 `/var/lib/ebpdns/state/`，**可配置**）。
//!
//! 因此本模块**不假设**"所有 part 与 `commit.json` 同目录"：
//!
//! ```text
//! /etc/ebpdns/config.json ← part（人类可编辑、可 diff、进包内清单 `_md5_package.txt`）
//! /var/lib/ebpdns/state/
//!     commit.json ← **提交点**（revision + 各 part 的 sha256/长度）
//!     rules.json ← part（规则唯一真源）
//!     subscriptions.json ← part
//!     history/<rev>/ ← 已提交的既有世代（每个含自己的 commit.json + part 副本）
//!     <part>.<rev>.tmp ← 暂存文件（崩溃残留，读方**从不**读）
//! ```
//!
//! ## fsync 顺序（**规范级要求**）
//!
//! ```text
//! for each part: write <part>.<rev>.tmp → fsync(文件) → **fsync(该 part 所在目录)**
//!                 （跨目录/跨文件系统时，这一步绝不可省：否则"文件内容已 fsync"不代表
//!                   "目录项已落盘"，掉电后 rename 前的目录项可能整体消失）
//! then: write commit.json.tmp → fsync(文件) → rename → **fsync(state/)**
//! then: rename 各 part 就位 → **fsync(各 part 目录)**→ fsync(state/)
//! ```
//!
//! **part 与 `commit.json` 可以分处不同目录、甚至不同文件系统**（`/etc` 与
//! `/var/lib` 在多数发行版上就是两个挂载点）—— 协议只要求"**先 fsync 各 part 目录**，
//! 再写提交点"，不要求它们在同一个文件系统上。跨文件系统时 rename 不可用（`EXDEV`），
//! 因此 part 的发布用"**同目录 `.tmp` → rename**"（每个 part 在自己的目录里原子替换），
//! 绝不做跨文件系统 rename。有专门的跨目录用例
//! （`cross_directory_parts_are_committed_atomically`）。
//!
//! ## 提交序列与"撕裂态 = 0"的论证
//!
//! 1. **快照早期世代**进 `history/<cur_rev>/`（含 `commit.json` 副本）—— 回退点；
//! 2. **写暂存区**每个 part 的 `<name>.<rev>.tmp` + `fsync(文件)` + `fsync(目录)`；
//! 3. **写提交记录**（**提交点**）：`commit.json.tmp` → fsync → rename → fsync(state/)；
//! 4. **发布 part**同目录 rename `.tmp` → 正式名 + fsync 各目录；
//! 5. **清理**超出 `history_keep` 的最老世代（默认保留 2，**至少 1**）。
//!
//! * 在**第 3 步之前**崩溃 ⇒ `commit.json` 还是早期的 ⇒ 读方看到**早期世代**（一致）；
//! * 在**第 3 步之后、第 4 步之前**崩溃 ⇒ `commit.json` 写着**新 part 的 sha256**、
//!   而正式 part 文件仍是**早期字节**⇒ 校验失败 ⇒ **回退上一代**⇒ 得到**早期世代**（一致）；
//! * 在**第 4 步之后**崩溃 ⇒ 新 part 已就位且与 `commit.json` 吻合 ⇒ **新世代**（一致）。
//!
//! 三条路径的落点只有"早期"或"新"，**没有第三种**—— 这就是"撕裂态 = 0"。该论证已被
//! `scripts/run_crash_inject.sh` 的 **100 次**注入实测（4 个阶段 + 外部 `kill -9`）。
//!
//! ## 摘要算法：用 **SHA-256**（复用已在依赖树里的 `sha2`）
//!
//! 任务书原文写的是"各 part 的 md5"，但同一份任务书的补充要求是：
//! **"若 `sha2`/`sha1`/`ring` 的摘要已在依赖树里，优先复用它，避免维护第二份哈希实现"**。
//! 实测：`Cargo.lock` **已含**`sha2 0.11.0`（`quinn` → `rustls` → `ring` 链上的传递依赖），
//! 把它提为 `ebpdns-server` 的直接依赖 **不需要任何新下载**（`cargo check --offline` 通过），
//! `Cargo.lock` 只多一行 `"sha2"`。因此**不自己造哈希**用 `sha2::Sha256`。
//!
//! **口径（必须写清）**本摘要只用于**撕裂 / 意外损坏检测**，**不是抗攻击**用途 ——
//! 能改写 part 的攻击者同样能改写 `commit.json`，本层不承担防篡改职责（鉴权在 HTTP 层）。
//! 调用点**只在提交流程**（不在查询热路径）。
//!
//! ## 边界
//!
//! * 无 SQLite、无新功能；新增依赖仅"已在 lock 里的 `sha2`"；
//! * 目录 fsync 在不支持的文件系统上**静默降级**（与既有四处实现同口径）；
//! * 暂存文件名含 `revision` ⇒ 两个写者不会共用任何临时路径；
//!   跨进程的"丢失更新"由 `if-revision`（HTTP 层）负责，本模块提供 `revision` 读值；
//! * 本模块**不解析业务语义**（不知道 `rules`/`config` 长什么样），只做"多 part 的原子世代"。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

/// 单个 part 的提交元数据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartMeta {
    /// part 的**绝对路径**（如 `/etc/ebpdns/config.json`）。
    ///
    /// 用绝对路径而不是"相对 state/ 的路径"，因为裁决 1 要求 `config.json` 留在
    /// `/etc/ebpdns/`（与 `state/` 不同目录、可能不同文件系统）。
    ///
    /// 非 UTF-8 路径只作**人读/排序**用途（`display()` 会丢字节），
    /// 读写文件系统必须用 [`PartMeta::pathbuf`]（优先无损 sidecar [`PartMeta::path_hex`]）。
    pub path: String,
    /// 非 UTF-8 part 路径的**原始字节**（十六进制小写）。
    ///
    /// 为什么需要：`commit.json` 是 JSON，字符串只能承载 UTF-8。 及更早只写
    /// `path`（`to_string_lossy()`），非 UTF-8 的 `config.json` 路径会被写成 U+FFFD
    /// ⇒ 下次启动 `verify()` 找不到该 part（“必需 part 缺失”/回退告警），撕裂检测对
    /// 该 part 失效。本字段只在路径**不是**UTF-8 时出现（UTF-8 路径不写 ⇒ `commit.json`
    /// 逐字节不变）；其他版本二进制忽略未知字段，行为与 相同（不会变差）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    /// 内容的 **SHA-256**（十六进制小写，64 字符）。
    ///
    /// 字段名保留 `md5` 会误导（值不是 md5）⇒ 用 `sha256`； 是**新格式**，
    /// 没有既有包袱（早期树没有 `commit.json`，会被识别为 `Legacy` 并迁移）。
    pub sha256: String,
    /// 字节数。
    pub bytes: u64,
}

impl PartMeta {
    /// 由路径与内容构造 part 元数据（非 UTF-8 路径自动带 `path_hex`）。
    fn new(path: &Path, body: &[u8]) -> Self {
        PartMeta {
            path: path.to_string_lossy().to_string(),
            path_hex: path_hex_encode(path),
            sha256: sha256_hex(body),
            bytes: body.len() as u64,
        }
    }

    /// 读写文件系统时**唯一**应使用的路径：优先无损 `path_hex`，否则 `path`。
    pub fn pathbuf(&self) -> PathBuf {
        self.path_hex
            .as_deref()
            .and_then(path_hex_decode)
            .unwrap_or_else(|| PathBuf::from(&self.path))
    }
}

/// 提交暂存文件的**有界 ASCII 名**（`<rev>` + 绝对路径字节的 FNV-1a）。
///
/// 暂存文件写在目标 part 的同目录、随后 `rename` 覆盖目标；只要同目录内唯一即可。
/// 固定 ~54 B，不再受原文件名长度 / 非 UTF-8 展开影响（`<lossy-name>.<rev>.tmp`
/// 对 250 B 非 UTF-8 名会展开到 >255 ⇒ 整个世代提交 `ENAMETOOLONG`）。
fn part_tmp_name(path: &Path, rev: u64) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.as_os_str().as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(".ebpdns-part-{rev}-{h:016x}.tmp")
}

/// 把路径字节编码为十六进制（UTF-8 路径返回 `None`，不写 sidecar）。
fn path_hex_encode(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    if path.to_str().is_some() {
        return None;
    }
    let bytes = path.as_os_str().as_bytes();
    let mut s = String::with_capacity(bytes.len() * 2);
    use std::fmt::Write as _;
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    Some(s)
}

/// 解码 `path_hex`；非法十六进制返回 `None`（回退到有损 `path`）。
fn path_hex_decode(hex: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let b = hex.as_bytes();
    // 空串不是合法路径 —— 若不拒绝，`pathbuf()` 会得到 `""` 而不是回退到
    // `path`（坏 `commit.json` 会把 part 指向空路径）。
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < b.len() {
        out.push((val(b[i])? << 4) | val(b[i + 1])?);
        i += 2;
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(out)))
}

/// `commit.json` 的结构（**提交点**）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    /// 单一递增世代号（毫秒时间戳；小于等于当前值时 +1 ⇒ 严格递增）。
    pub revision: u64,
    /// 写者身份（`"api"` / `"subscribe:<id>"` / `"cli:migrate-config"` …）—— 核验用。
    #[serde(default)]
    pub writer: String,
    /// 提交时刻（epoch 秒）。
    #[serde(default)]
    pub committed_at: u64,
    /// 本次提交若由**回退**产生：从哪个坏 revision 退回。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<u64>,
    /// 各 part（按 `path` 排序 ⇒ `commit.json` 逐字节稳定）。
    pub parts: Vec<PartMeta>,
}

impl Commit {
    /// 按**无损路径**查 part（`path_hex` 优先）。
    ///
    ///  仍按 `p.path`（`to_string_lossy()`）比较 ⇒ 非 UTF-8 路径
    /// 永远查不到（当前无生产调用方，属公开 API 陷阱）。与 `verify()`/`restore` 同口径。
    pub fn part(&self, path: &Path) -> Option<&PartMeta> {
        self.parts.iter().find(|p| p.pathbuf() == path)
    }
}

/// 打开 `state/` 的判定结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadState {
    /// 没有 `commit.json`： 布局（或全新安装）—— **不是错误**，调用方应迁移。
    Legacy,
    /// `commit.json` + 全部 part 校验通过。
    Committed(Commit),
    /// 当前世代损坏 ⇒ 已回退到上一代。
    RolledBack { broken: u64, restored: Commit },
    /// 当前与上一代都不可用 —— **必须**报警。
    Torn { reason: String },
}

/// 提交阶段名（传给 [`StateStore::crash_hook`]，也是崩溃注入报告的键）。
pub const STAGE_AFTER_STAGE_PARTS: &str = "after-stage-parts";
pub const STAGE_AFTER_COMMIT_JSON: &str = "after-commit-json";
pub const STAGE_AFTER_RENAME_PARTS: &str = "after-rename-parts";
pub const STAGE_AFTER_PRUNE: &str = "after-prune";

/// 读方 / 写方共用的 store。
pub struct StateStore {
    /// `state/`（`commit.json` 与 `history/` 所在）。
    dir: PathBuf,
    /// 保留的既有世代数（默认 2；至少 1）。
    history_keep: usize,
    /// **崩溃注入钩子**（仅验收用）：提交各阶段末尾调用，可在其中 `abort()`。
    /// 生产路径恒为 `None`（一次 `Option` 判空）。
    pub crash_hook: Option<fn(&'static str)>,
    /// serving_revision**读方**当前实际服务**的世代（0 = 无/未知）。
    ///
    /// 之后每次订阅刷新都推进 `commit.json.revision`，但 `serving_revision` **永不更新**
    /// ⇒ `/api/status` 长期显示“revision 1792903065113 / serving 1792900985921”。
    /// 现在由各写者在“**提交成功且索引已就绪**”处调用 [`StateStore::mark_serving_current`]；
    serving_rev: AtomicU64,
    ///
    /// SHA-256（订阅刷新世代含 3.4 MB `rules_sub.json`）⇒ 每周期数 MB 分配 + 阻塞 IO。
    /// 该值只在提交点变化时才会变，因此 commit/replace_commit/prune 时失效即可。
    prev_ok: AtomicU8,
    /// 本进程分配过的最大 revision（锁内单调递增的兜底）。
    ///
    /// `next_revision` 在**锁内**（`state_txn` 由调用方持有）读磁盘当前值 + 本原子值，
    /// 取 `max(now_ms, cur+1, last+1)`：即使墙钟回拨/同毫秒连续提交，也不会产生相同
    /// revision（相同 revision 会让 `history/<rev>/` 互相覆盖）。
    last_rev: AtomicU64,
}

/// SHA-256（十六进制小写）。见模块头"摘要算法"一节。
pub fn sha256_hex(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(body);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 目录 fsync（best-effort；不支持时静默降级，与既有四处实现同口径）。
///
/// 实现收敛到 [`crate::io_atomic::fsync_dir_best_effort`]。
pub fn fsync_dir(dir: &Path) {
    crate::io_atomic::fsync_dir_best_effort(dir);
}

/// 某个文件所在目录（空父路径 → `.`）。
fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// 单个文件：`write tmp → fsync(file) → rename → fsync(dir)`。
///
/// 四步协议收敛到 [`crate::io_atomic::atomic_write_bytes_opts`]。
/// tmp 命名逐字保留（`<stem>.<ext>tmp`；无扩展名 ⇒ `<path>.tmp`），失败**不清理**tmp
/// （由启动 `cleanup_stale_tmp` 回收，既有语义）。
fn atomic_write(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!(
        "{}tmp",
        path.extension()
            .map(|e| format!("{}.", e.to_string_lossy()))
            .unwrap_or_default()
    ));
    let opts = crate::io_atomic::WriteOptions {
        tmp: crate::io_atomic::TmpName::Explicit(tmp),
        create_parent: false,
        cleanup_on_error: false,
        // 回退恢复（`restore_history_parts`）也走本函数 ——
        // 必须保留目标原有权限位；目标不存在时 `preserve_mode` 的兜底是 0640。
        preserve_mode: true,
    };
    crate::io_atomic::atomic_write_bytes_opts(path, body, &opts)
}

/// 提交 part 时**保留目标文件原有权限位**（不存在 ⇒ `0640`）。
///
/// # 缺陷
///
/// `install.sh` 用 `install -m 0640` 安装 `/etc/ebpdns/config.json`；但每次
/// `PUT /api/config` 的提交路径是 `File::create(tmp)`（默认 `0644`，受 umask 影响）
/// → `fsync` → `rename`。**rename 保留 tmp 的权限**⇒ 第一次保存配置就把
/// `0640` 放宽成 `0644`（配置里有上游地址/凭据，属真实安全回归）。
///
/// # 修法
///
/// 提交前把**目标文件现有**权限位复制到 tmp；目标不存在（例如新增 part / 首次提交）
/// ⇒ 用安装口径 `0640`（绝不是 `0644`）。非 unix 平台为空实现。
#[cfg(unix)]
fn preserve_or_default_part_mode(tmp: &Path, target: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(target)
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(0o640);
    let _ = fs::set_permissions(tmp, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn preserve_or_default_part_mode(_tmp: &Path, _target: &Path) {}

impl StateStore {
    /// 打开（或按需创建）`state/` 目录。**不写盘**。
    pub fn open(dir: impl Into<PathBuf>, history_keep: usize) -> std::io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(dir.join("history"))?;
        Ok(Self {
            dir,
            history_keep: history_keep.max(1),
            crash_hook: None,
            serving_rev: AtomicU64::new(0),
            prev_ok: AtomicU8::new(0),
            last_rev: AtomicU64::new(0),
        })
    }

    /// 同 [`StateStore::open`]，但装一个崩溃注入钩子（**仅验收用**）。
    pub fn open_with_crash_hook(
        dir: impl Into<PathBuf>,
        history_keep: usize,
        hook: fn(&'static str),
    ) -> std::io::Result<Self> {
        let mut s = Self::open(dir, history_keep)?;
        s.crash_hook = Some(hook);
        Ok(s)
    }

    fn hit(&self, stage: &'static str) {
        if let Some(h) = self.crash_hook {
            h(stage);
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn history_keep(&self) -> usize {
        self.history_keep
    }

    /// 读当前 `commit.json`（不校验 part）。
    pub fn read_commit(&self) -> Option<Commit> {
        self.read_commit_at(&self.dir)
    }

    fn read_commit_at(&self, dir: &Path) -> Option<Commit> {
        let raw = fs::read(dir.join("commit.json")).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// 该 part 是否为**不可缺失**的必需文件。
    ///
    /// `config.json` 是生效配置；`rules.json` 是 的规则**唯一真源**。
    /// 其余 part（`rules_local.json` 镜像、订阅文件等）缺失只做告警 + `missing_parts` 上报，
    /// 因为 交付收尾会正常删除镜像。
    fn is_required_part(p: &PartMeta) -> bool {
        matches!(
            p.pathbuf().file_name().and_then(|s| s.to_str()),
            Some("config.json" | "rules.json")
        )
    }

    /// 逐 part 比对 sha256/长度。
    ///
    /// **`hist_rev = Some(rev)` 时必须读 `history/<rev>/parts/...` 里的副本，而不是
    /// live 路径**—— 否则"回退"会拿**当前（已损坏）**的文件去校验既有世代，永远失败
    /// （实测：`missing_part` / `cross_directory` 两个用例都被误判成 `Torn`）。
    ///
    /// **[修法]**`NotFound` **不再**算"损坏"，而是**从判据里剔除**
    /// 该 part（返回时给出清单）。
    ///
    /// 为什么：`NotFound` 与"内容被改坏"是**两类不同的事实**。
    /// * 内容损坏（长度/sha256 不符）⇒ 这一代真的不可信 ⇒ 必须回退；
    /// **文件不存在**⇒ 分两种情况：
    ///   ① **回退点本来就不含它**（例如 part 是 才加入提交计划的）⇒ 这一代
    ///   对"当前读方"依然完全可用，判"撕裂"并回退是**误报**；
    ///   ② 文件被外部删掉 ⇒ 回退是**对的**，但应当由调用方按"这一代缺了一个 part"
    ///   的事实决定（`verify` 会把清单交出去）。
    ///
    /// 实测的后果就是 ①：交付收尾**故意删除**了 `rules_local.json` 镜像，
    /// 而早期世代 `commit.json` 里仍记着它 ⇒ **每次启动**都刷
    /// `WARN 当前世代校验失败 ⇒ 已回退上一代`（内容其实一条没丢）。
    /// 把 `NotFound` 从"不可信"里剔除之后，只有**内容真的对不上**才会回退。
    ///
    /// 返回值：`Ok(missing)` = 校验通过（`missing` 是"记录里但盘上没有"的**可选**
    /// part 清单，供调用方记录/告警）；`Err(reason)` = 这一代**内容**不可信，或
    /// **必需**part 缺失。
    ///
    /// `config.json` / `rules.json`（规则真源）
    /// 缺失是**必需 part 缺失**⇒ 本世代不可信，走回退/ Torn；只有镜像类 part
    /// （`rules_local.json`、订阅文件等）缺失才继续 `Committed + missing_parts`。
    fn verify(&self, c: &Commit, hist_rev: Option<u64>) -> Result<Vec<String>, String> {
        let mut missing: Vec<String> = Vec::new();
        let mut missing_required: Vec<String> = Vec::new();
        for p in &c.parts {
            let path = match hist_rev {
                Some(rev) => self.hist_part_path(rev, &p.pathbuf()),
                None => p.pathbuf(),
            };
            let body = match fs::read(&path) {
                Ok(b) => b,
                // 只有 `NotFound` 才走"剔除"；权限/IO 错误仍然是"这一代不可读"。
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(p.path.clone());
                    if Self::is_required_part(p) {
                        missing_required.push(p.path.clone());
                    }
                    continue;
                }
                Err(e) => return Err(format!("part `{}` 不可读: {e}", p.path)),
            };
            if body.len() as u64 != p.bytes {
                return Err(format!(
                    "part `{}` 长度不符（磁盘 {} / 记录 {}）",
                    p.path,
                    body.len(),
                    p.bytes
                ));
            }
            let got = sha256_hex(&body);
            if got != p.sha256 {
                return Err(format!(
                    "part `{}` sha256 不符（磁盘 {} / 记录 {}）",
                    p.path, got, p.sha256
                ));
            }
        }
        if !missing_required.is_empty() {
            return Err(format!(
                "必需 part 缺失: {}（config.json / rules.json 是安全与规则真源，\
                 缺失不得降级为 Committed；可选镜像见 missing_parts）",
                missing_required.join(", ")
            ));
        }
        Ok(missing)
    }

    /// 记录里存在、盘上**不存在**的 part（**；端点可观测）。
    ///
    /// 不判"撕裂"（见 [`StateStore::verify`]），但**必须如实回报**——
    /// 否则"回退到 仍可读"的镜像承诺会静默失效。
    pub fn missing_parts(&self) -> Vec<String> {
        // 这里只回答"盘上不存在"，不做全量摘要校验
        // （状态端点每次轮询都调用它，必须 O(parts) 次 stat，而不是读全文件算 sha256）。
        // 必需 part 的存在性由 `load()` 的 `verify()` 另行 fail-closed。
        match self.read_commit() {
            Some(c) => c
                .parts
                .iter()
                .filter(|p| !p.pathbuf().exists())
                .map(|p| p.path.clone())
                .collect(),
            None => Vec::new(),
        }
    }

    /// 已提交的既有世代（升序）。
    pub fn history_generations(&self) -> Vec<u64> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(self.dir.join("history")) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    if let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<u64>().ok()) {
                        out.push(n);
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// **打开时读取并校验**（语义见 [`LoadState`]）。
    ///
    /// **[]**盘上**缺失**的 part 不再判撕裂（见 [`StateStore::verify`]），
    /// 但会打一条 WARN 如实报告 —— 因此"故意删掉 `rules_local.json` 镜像"这类
    /// 正常维护动作不会让每次启动都刷"已回退到上一代"。
    /// 把 `history/<rev>/parts/...` **真正写回 live 路径**
    /// 并 fsync（不是只返回一个 `RolledBack` 状态）。
    ///
    /// 仍读 live 文件 ⇒ 实际服务的是"一部分新、一部分早期"的撕裂世代。
    pub fn restore_history_parts(&self, rev: u64, c: &Commit) -> std::io::Result<()> {
        for p in &c.parts {
            let src = self.hist_part_path(rev, &p.pathbuf());
            match fs::read(&src) {
                Ok(body) => {
                    // 原子写回 live；write 内部 fsync 文件并 rename + fsync 目录。
                    atomic_write(&p.pathbuf(), &body)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // 既有副本缺这个 part ⇒ 保留 live 原样，交给下面的复验判定
                    // （复验发现缺失 ⇒ Torn，而不是"装作回退成功"）。
                }
                Err(e) => return Err(e),
            }
        }
        // 必须从 live 删除 —— 否则读方会把“回退前的较新订阅文件”与回退后的早期 config
        // 组合使用（混合世代）。`rules.json` 不在此列：早期既有世代可能没有它的副本，
        for name in ["rules_sub.json", "rules_local.json"] {
            let live = self.dir.join(name);
            if c.parts.iter().any(|p| p.pathbuf() == live) {
                continue;
            }
            match fs::remove_file(&live) {
                Ok(()) => tracing::warn!(
                    path = %live.display(),
                    "回退清理：删除不在回退世代中的 live part（避免混合世代）"
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn load(&self) -> LoadState {
        let ls = self.load_inner();
        // **serving_revision**启动时把“实际服务的世代”写进原子字段
        // （`Committed` = 当前；`RolledBack` = 恢复的既有；`Legacy`/`Torn` = 无）。
        let serving = match &ls {
            LoadState::Committed(c) => c.revision,
            LoadState::RolledBack { restored, .. } => restored.revision,
            _ => 0,
        };
        self.serving_rev.store(serving, Ordering::Relaxed);
        ls
    }

    fn load_inner(&self) -> LoadState {
        let Some(cur) = self.read_commit() else {
            return LoadState::Legacy;
        };
        let why = match self.verify(&cur, None) {
            Ok(missing) => {
                if !missing.is_empty() {
                    tracing::warn!(
                        revision = cur.revision,
                        missing = ?missing,
                        "`commit.json` 记录的部分 part **在盘上不存在**本次仍按**当前世代**使用\
                         （内容可校验的 part 全部一致；缺失通常是『计划变更后删掉了早期 part』，\
                         例如 不再写 `rules_local.json` 镜像）。\
                         若这是误删，请从 history 目录恢复，或重跑一次 `migrate-config`。"
                    );
                }
                return LoadState::Committed(cur);
            }
            Err(e) => e,
        };
        tracing::warn!(
            revision = cur.revision,
            reason = %why,
            "state/ 当前世代校验失败（撕裂）⇒ 回退上一代"
        );
        let mut cands: Vec<u64> = self
            .history_generations()
            .into_iter()
            .filter(|r| *r < cur.revision)
            .collect();
        cands.sort_unstable_by(|a, b| b.cmp(a));
        for rev in cands {
            let hdir = self.dir.join("history").join(rev.to_string());
            if let Some(c) = self.read_commit_at(&hdir) {
                if self.verify(&c, Some(rev)).is_ok() {
                    // 回退必须"落地"—— 先把既有 parts 写回
                    // live 路径，再**复验**live；任何缺失/不符 ⇒ Torn（fail-fast，
                    // 绝不带着混合世代继续服务）。
                    if let Err(e) = self.restore_history_parts(rev, &c) {
                        tracing::error!(broken = cur.revision, restored = rev, error = %e,
                            "回退失败：无法把 history parts 恢复到 live ⇒ TORN");
                        return LoadState::Torn {
                            reason: format!("回退恢复 history/{rev} 失败: {e}"),
                        };
                    }
                    match self.verify(&c, None) {
                        Ok(missing) if missing.is_empty() => {
                            let mut restored = c.clone();
                            restored.rolled_back_from = Some(cur.revision);
                            if let Err(e) = self.replace_commit(&restored) {
                                return LoadState::Torn {
                                    reason: format!("回退已恢复 parts 但提交点写回失败: {e}"),
                                };
                            }
                            tracing::warn!(
                                broken = cur.revision,
                                restored = rev,
                                "已回退到上一代（**live parts 已从 history 恢复并复验通过**）"
                            );
                            return LoadState::RolledBack {
                                broken: cur.revision,
                                restored,
                            };
                        }
                        Ok(missing) => {
                            return LoadState::Torn {
                                reason: format!(
                                    "回退后 live 仍缺失 part（拒绝服务混合世代）: {missing:?}"
                                ),
                            };
                        }
                        Err(e) => {
                            return LoadState::Torn {
                                reason: format!("回退恢复后 live 复验失败: {e}"),
                            };
                        }
                    }
                }
            }
        }
        LoadState::Torn { reason: why }
    }

    /// serving_revision**把“当前提交点世代”标记为**正在服务**。
    ///
    /// 只在「提交成功 + 索引已就绪」处调用（config-only 提交在配置生效后调用）。
    /// 返回新 serving 值；无提交点 ⇒ `None`（不改）。
    pub fn mark_serving_current(&self) -> Option<u64> {
        let rev = self.current_revision()?;
        self.serving_rev.store(rev, Ordering::Relaxed);
        Some(rev)
    }

    /// 当前**实际服务**的世代（`None` = 未启用/无提交点/`Torn`）。
    pub fn serving_revision(&self) -> Option<u64> {
        match self.serving_rev.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        }
    }

    /// 当前 revision（无 `commit.json` ⇒ `None`）。
    pub fn current_revision(&self) -> Option<u64> {
        self.read_commit().map(|c| c.revision)
    }

    /// 分配新 revision：严格大于磁盘当前值**与本进程已分配值**。
    ///
    /// 调用方必须持有 `state_txn`（这是"唯一串行化点"）；
    /// `max(now_ms, cur+1, last+1)` 保证同毫秒连续提交 / 墙钟回拨时也严格单调。
    pub fn next_revision(&self, now_ms: u64) -> u64 {
        let cur = self.current_revision().unwrap_or(0);
        let last = self.last_rev.load(Ordering::Relaxed);
        let mut rev = now_ms;
        if rev <= cur {
            rev = cur.saturating_add(1);
        }
        if rev <= last {
            rev = last.saturating_add(1);
        }
        self.last_rev.store(rev, Ordering::Relaxed);
        rev
    }

    /// 既有世代里某个 part 的**备份路径**（把绝对路径扁平化到 history 目录下）。
    fn hist_part_path(&self, rev: u64, part: &Path) -> PathBuf {
        // `/etc/ebpdns/config.json` → `history/<rev>/parts/etc/ebpdns/config.json`
        // （去掉前导 `/`，保留目录结构 ⇒ 人可读、可 diff）
        //
        // `part` 是 `Path` 而不是字符串 —— 非 UTF-8 目录/文件名按
        // `OsStr` 原始字节拼路径（既有副本名也保字节），不会再被 `display()` 破坏。
        let rel = part.strip_prefix("/").unwrap_or(part);
        self.dir
            .join("history")
            .join(rev.to_string())
            .join("parts")
            .join(rel)
    }

    /// **两阶段提交**把 `parts`（`绝对路径 -> 内容`）作为一个世代原子提交。
    ///
    /// `writer` 写进 `commit.json`（核验）。返回新 [`Commit`]。
    ///
    /// **调用方必须**保证 `parts` 的路径是绝对路径（跨目录是本模块的常态，
    /// 见模块头"目录布局"）。相对路径会被解释为相对**进程 CWD**，用于测试。
    /// `parts`（存在则自动带上；不存在则交由 [`StateStore::verify`] 的独立必需检查拒绝）。
    ///
    /// 早期行为：config-only（前端值未变的“应用配置”、上游 CRUD、`/api/reprobe`、
    /// 订阅刷新）只把 `config.json` 放进 `commit.parts` ⇒ `rules.json` 被删/改坏后
    /// `verify()` 完全看不见，重启仍报 `Committed` 且本地规则为空（安全 fail-open）。
    fn auto_rules_part(
        &self,
        parts: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> std::io::Result<Option<(PathBuf, Vec<u8>)>> {
        let rules = self.dir.join("rules.json");
        if parts.contains_key(&rules) {
            return Ok(None);
        }
        match fs::read(&rules) {
            Ok(b) => Ok(Some((rules, b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn commit(
        &self,
        parts: &BTreeMap<PathBuf, Vec<u8>>,
        writer: &str,
        now_ms: u64,
        now_s: u64,
    ) -> std::io::Result<Commit> {
        let new_rev = self.next_revision(now_ms);
        let cur = self.read_commit();
        let extra_rules = self.auto_rules_part(parts)?;

        // ---- 第 1 步：快照早期世代进 history/<cur_rev>/（回退点）----
        if let Some(c) = &cur {
            for p in &c.parts {
                let live = p.pathbuf();
                let dst = self.hist_part_path(c.revision, &live);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if live.is_file() {
                    fs::copy(&live, &dst)?;
                }
            }
            let hdir = self.dir.join("history").join(c.revision.to_string());
            atomic_write(&hdir.join("commit.json"), &serde_json::to_vec_pretty(c)?)?;
        }

        // ---- 第 2 步：写暂存区 + fsync(文件) + **fsync(该 part 的目录)**----
        //
        // 暂存文件名含 `new_rev` ⇒ 两个写者（或同一写者的下次提交）不共用临时路径。
        // 跨目录/跨文件系统时，"先 fsync 各 part 目录"是**规范级要求**否则
        // "文件内容已落盘"不代表"目录项已落盘"。这里对**每个 part 的父目录**都做一次。
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new(); // (tmp, final)
        for (path, body) in parts.iter().chain(extra_rules.iter().map(|(p, b)| (p, b))) {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            // 暂存名**不再按 `display()` 拼**—— 非 UTF-8 长文件名经
            // `to_string_lossy()` 会被 U+FFFD 放大（0xFF → 3 B）⇒ `<name>.<rev>.tmp`
            // 超过 NAME_MAX，**整个世代提交失败**（API 500、规则/订阅不落盘）。
            // 暂存文件是瞬时产物：用固定宽度 ASCII 名（绝对路径字节的稳定哈希 + revision），
            // 既 ≤ NAME_MAX，又保证同目录不同 part / 不同世代不冲突。
            let tmp = dir_of(path).join(part_tmp_name(path, new_rev));
            {
                let mut f = fs::File::create(&tmp)?;
                f.write_all(body)?;
                f.sync_all()?;
            }
            // 把目标文件现有权限位带进 tmp（不存在 ⇒ 0640），
            // 否则 rename 后的 `config.json` 会被放宽成 File::create 的默认 0644。
            preserve_or_default_part_mode(&tmp, path);
            fsync_dir(dir_of(path)); // ← 每个 part 的目录都 fsync
            staged.push((tmp, path.clone()));
        }
        self.hit(STAGE_AFTER_STAGE_PARTS);

        // ---- 第 3 步：写 commit.json（**提交点**）----
        let mut metas: Vec<PartMeta> = parts
            .iter()
            .chain(extra_rules.iter().map(|(p, b)| (p, b)))
            .map(|(path, body)| PartMeta::new(path, body))
            .collect();
        metas.sort_by(|a, b| a.path.cmp(&b.path));
        let commit = Commit {
            revision: new_rev,
            writer: writer.to_string(),
            committed_at: now_s,
            rolled_back_from: None,
            parts: metas,
        };
        atomic_write(
            &self.dir.join("commit.json"),
            &serde_json::to_vec_pretty(&commit)?,
        )?;
        self.hit(STAGE_AFTER_COMMIT_JSON);

        // ---- 第 4 步：发布 part（**同目录**rename + fsync 各目录）----
        for (tmp, target) in &staged {
            fs::rename(tmp, target)?;
            fsync_dir(dir_of(target));
        }
        fsync_dir(&self.dir);
        self.hit(STAGE_AFTER_RENAME_PARTS);

        // ---- 第 5 步：清理超出上限的既有世代（**无论如何都执行**）----
        //
        // **[]**的第 3/4 步失败会 `return Err` ⇒ 直接跳过
        // 裁剪，于是 `history_keep=2` 却能在盘上留下 3 个世代目录（多出的正是第 1 步
        // 快照 + 第 3 步失败留下的）。现在把裁剪抽成 [`StateStore::prune_history`]
        // 并在**成功路径的末尾**调用；失败路径由**下一次**提交/启动补偿调用。
        self.prune_history();
        self.hit(STAGE_AFTER_PRUNE);
        self.prev_ok.store(0, Ordering::Relaxed);
        Ok(commit)
    }

    /// **裁剪既有世代 + 核验元信息**（**+ **）。
    ///
    /// 两件事一起做，因为它们有同一个上限（`history_keep`）：
    /// 1. 世代目录 `history/<rev>/`：超出上限的最老世代 ⇒ 删目录；
    /// 2. **核验元信息**`history/<rev>.meta.json`（引入，`write_meta`）：
    ///   **从不裁剪**⇒ 生产实测 `history/` 里 86 个 `.meta.json` vs **4**个
    ///    世代目录（时间跨度约 1 小时）⇒ **无界增长**。
    ///
    /// 判据（保守，宁可多留不可误删）：
    /// * 早于"保留世代里最老的那个"的 meta ⇒ 删（它的世代已经不存在了）；
    /// **当前 `commit.json` 的 revision 的 meta 永不留**（它属于"正在服役"的世代，
    ///   meta 是旁路证据，不需要与 `commit.json` 争位置）；
    /// * 解析不出数字的 `.meta.json` ⇒ 按"**早于阈值**"处理（临时文件名形态），
    ///   阈值缺失时保守保留。
    ///
    /// 幂等：重复调用只删已经该删的；`history_keep >= 1` 由 [`StateStore::open`] 保证。
    /// 裁剪**保留集合**。
    ///
    /// 规则（保守，宁可多留不可误删）：
    /// **保留**全部 `history/<rev>/` 世代目录对应的 meta；以及**当前**`commit.json`
    ///   的 revision 的 meta（那是"正在服役世代"的旁证，删了反而丢核验）；
    /// **删除**不在保留集合里的 meta（= 世代目录已经被裁掉的那些，以及
    ///   解析不出数字的临时文件名形态）。
    ///
    /// 反例说明为什么不能简单用"早于最老保留世代就删"：
    /// 留 2 代、当前代 = 6000 时的世代目录是 `[4000, 5000]`，而 `4000` 正是**回退点**，
    /// 它的 meta 必须留；`3000` 及更早才是可删的。同理 `6000.meta.json`（当前代）
    /// 不删 —— 读方按"meta ∩ 世代目录"求交即可，多一条当前代的 meta 不含歧义。
    pub fn prune_history(&self) -> usize {
        let mut removed = 0usize;
        let mut hist = self.history_generations();
        while hist.len() > self.history_keep {
            let oldest = hist.remove(0);
            let _ = fs::remove_dir_all(self.dir.join("history").join(oldest.to_string()));
            removed += 1;
        }
        // ---- 核验 meta：只留"保留世代 + 当前代" ----
        let mut keep: std::collections::BTreeSet<u64> = hist.iter().copied().collect();
        if let Some(cur) = self.current_revision() {
            keep.insert(cur);
        }
        let hdir = self.dir.join("history");
        let Ok(rd) = fs::read_dir(&hdir) else {
            return removed;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(rev_s) = name.strip_suffix(".meta.json") else {
                continue;
            };
            // 解析不出数字（临时文件形态 / 已被裁掉的世代）⇒ 删除。
            let doomed = match rev_s.parse::<u64>() {
                Ok(rev) => !keep.contains(&rev),
                Err(_) => true,
            };
            if doomed && fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// 读某个 part 的当前内容。
    pub fn read_part(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        fs::read(path)
    }

    /// **崩溃后的可用世代**（"撕裂态 = 0"的**正向**判据）。
    ///
    /// 只要**存在至少一个**校验通过的世代就返回 `Some((revision, 来源))`；
    /// 全部不可用才返回 `None`（= 撕裂）。
    pub fn available_generation(&self) -> Option<(u64, String)> {
        if let Some(c) = self.read_commit() {
            if self.verify(&c, None).is_ok() {
                return Some((c.revision, "current".into()));
            }
        }
        for rev in self.history_generations().into_iter().rev() {
            let hdir = self.dir.join("history").join(rev.to_string());
            if let Some(c) = self.read_commit_at(&hdir) {
                if self.verify(&c, Some(rev)).is_ok() {
                    return Some((rev, format!("history:{rev}")));
                }
            }
        }
        None
    }

    /// 残留的暂存文件（`*.tmp`）。读方**完全不读**它们；崩溃后可能残留（预期行为）。
    ///
    /// **[]**扫描范围 = **`state/` + 提交点记录的全部 part 目录**。
    ///  只扫 `state/`，而暂存文件写在**每个 part 自己的目录**里
    /// （`/etc/ebpdns/config.json.<rev>.tmp`）⇒ ENOSPC 复现后 `/etc` 侧的
    /// `config.json.1792185599074.tmp` **永远没人清**（启动清理只报 `removed=2`，
    /// 两个都在 `state/`）。
    pub fn leftover_tmp(&self) -> Vec<String> {
        let mut roots: Vec<PathBuf> = vec![self.dir.clone()];
        // 提交点里的 part 目录（可能在 /etc 等别处）；再加 rules.json 所在目录
        //（真源与 commit.json 同目录，但显式列出更稳）。
        if let Some(c) = self.read_commit() {
            for p in &c.parts {
                let d = dir_of(&p.pathbuf()).to_path_buf();
                if !roots.contains(&d) {
                    roots.push(d);
                }
            }
        }
        let mut out: Vec<String> = Vec::new();
        let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        for root in roots {
            let mut stack = vec![root.clone()];
            while let Some(d) = stack.pop() {
                let Ok(rd) = fs::read_dir(&d) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
                        if n.ends_with(".tmp") && seen.insert(p.clone()) {
                            // 报告用"绝对路径"（跨目录时相对 `state/` 没有意义）。
                            out.push(p.to_string_lossy().to_string());
                        }
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// 清理**上一个进程崩溃留下的**残留暂存文件，覆盖 `state/` **与全部 part 目录**
    /// 。只删 `*.tmp`（读方从不引用它们，因此删除任意
    /// `*.tmp` 都安全）；幂等。生产路径在 `open()` 之后调用一次。
    pub fn cleanup_stale_tmp(&self) -> usize {
        let mut n = 0;
        for abs in self.leftover_tmp() {
            if fs::remove_file(&abs).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// 把任意 JSON 值序列化为 part 字节（**末尾一个换行**`git diff` / `md5sum` 友好）。
    pub fn json_bytes(v: &serde_json::Value) -> Vec<u8> {
        let mut b = serde_json::to_vec_pretty(v).unwrap_or_default();
        b.push(b'\n');
        b
    }

    /// 当前世代的 `commit.json` 快照（`None` = 无提交点）。
    pub fn snapshot(&self) -> Option<Commit> {
        self.read_commit()
    }

    /// 把某个**已存在的既有世代**（或当前世代）的 `commit.json` **原子替换**为
    /// [`crate::state_store::rollback_generation`] 写的回退记录。
    ///
    /// 只替换提交点、**不动任何 part 字节**回退的语义是"读方改看上一代"，
    /// 而上一代的 part 副本在 `history/<rev>/parts/...` 里已被
    /// [`StateStore::commit`] 第 1 步完整快照过 ⇒ 不需要重写 live part。
    /// （这与"回退当前世代"的动作等价，但**不需要**写权限之外的任何东西。）
    ///
    /// 生产路径只在 commit/replace_commit 时失效；测试会**带外**修改既有 part
    /// （模拟磁盘损坏），需要显式调用本方法后才能观察到新判据。
    #[doc(hidden)]
    pub fn invalidate_prev_ok(&self) {
        self.prev_ok.store(0, Ordering::Relaxed);
    }

    pub fn replace_commit(&self, c: &Commit) -> std::io::Result<()> {
        let out = atomic_write(
            &self.dir.join("commit.json"),
            &serde_json::to_vec_pretty(c).map_err(std::io::Error::other)?,
        );
        self.prev_ok.store(0, Ordering::Relaxed);
        out
    }

    /// **上一个世代是否完好可回退**（`/api/status.state_persist.prev_generation_ok`）。
    ///
    /// 判据（确定性，不看时间）：
    /// * 没有既有世代 ⇒ `false`（**没有回退点**，如实报告，不假装安全）；
    /// * 有既有世代 ⇒ 最新的那个必须 `verify(.., Some(rev))` 通过。
    ///
    /// 注意 `history/<rev>/` 里可能有**上一次提交留下的**快照（commit 第 1 步写入，
    /// 第 5 步只裁剪超限的最老世代）—— 那是**可用的**回退点，判为 `true` 是对的。
    ///
    /// 说明 —— 判据完全不变，只改**读法**
    ///  把 `self.read_commit()` 写在 `filter` 闭包里 ⇒ **每一个既有世代**都要
    /// 重新读盘 + `serde_json` 解析一遍**当前**`commit.json`；`history_keep=2` 时每次
    /// `/api/status` 多解析**两遍**同一个文件，选中的那个世代随后还要**再读一次**。
    /// 现在：当前世代 1 次、既有世代各 1 次，选中的世代**直接用已读到的那份**。
    /// 返回值与 **逐位相同**（`prev_generation_ok_is_unchanged_by_hoisting` 单测
    pub fn prev_generation_ok(&self) -> bool {
        match self.prev_ok.load(Ordering::Relaxed) {
            1 => return false,
            2 => return true,
            _ => {}
        }
        let v = self.prev_generation_ok_uncached();
        self.prev_ok.store(if v { 2 } else { 1 }, Ordering::Relaxed);
        v
    }

    fn prev_generation_ok_uncached(&self) -> bool {
        let gens = self.history_generations();
        if gens.is_empty() {
            return false;
        }
        // `read_commit().map(..).unwrap_or(true)` 同义）。
        let cur_rev = self.read_commit().map(|c| c.revision);
        let mut best: Option<(u64, Commit)> = None;
        for r in gens {
            let hdir = self.dir.join("history").join(r.to_string());
            let Some(c) = self.read_commit_at(&hdir) else {
                continue;
            };
            let eligible = match cur_rev {
                Some(cr) => r < cr,
                None => true,
            };
            if !eligible {
                continue;
            }
            if best.as_ref().is_none_or(|(b, _)| r > *b) {
                best = Some((r, c));
            }
        }
        match best {
            Some((rev, c)) => self.verify(&c, Some(rev)).is_ok(),
            None => false,
        }
    }
}

/* ===================================================================== */
/*：统一持久化事务（所有写者的唯一入口）                    */
/* ===================================================================== */

/// **进程内唯一串行化点**（`state/` 统一事务）。
///
/// 与 [`crate::rules_admin::rules_txn`] 是**同一把锁**（后者返回本函数的结果）：
///  `rules_txn` 已经是"规则面 + 订阅面共用的读改写锁"
/// （`subscribe::sub_txn()` 直接返回它），本函数把它**提升为统一持久化锁**
/// —— 现在 `PUT /api/config`（`api.rs`）也取它，于是三个面在**同一临界区**里
/// 完成「读早期 + 算新 + 提交」。
///
/// **为什么必须是异步锁**提交路径要 `spawn_blocking` 落盘（`subscribe` 侧
/// 已经在锁内 `await`），`parking_lot::Mutex` 不能跨 `await` 持有。
///
/// **锁序**（见 `rules_admin.rs` 文件头）：先取本锁 → 再取 `state.cfg`
/// （短临界区，不跨 `await`）→ 持锁期间不得再调用任何会取本锁的入口。
pub fn state_txn() -> &'static tokio::sync::Mutex<()> {
    static TXN: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    TXN.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// 统一事务的失败原因。
///
/// **[可观测性要求]**「**失败必须升 ERROR**，不得静默」——因此每个写者都必须把本
/// 枚举的两个变体分别映射为日志级别：
/// * [`CommitError::Conflict`] ⇒ **WARN**（客户端并发，不是故障；HTTP 层回 409，
///   带当前 `revision` 供客户端重读重试）；
/// * [`CommitError::Io`] ⇒ **ERROR**（含 `ENOSPC` / 权限 / 只读文件系统等
///   **提交中止**场景；上一代完好可回退，`Torn` 仍为 0）。
#[derive(Clone, Debug)]
pub enum CommitError {
    /// 期望世代与磁盘世代不符（丢失更新防护，HTTP 409）。
    Conflict {
        /// 客户端声明的期望世代。
        expected: u64,
        /// 磁盘当前世代（客户端应据此重读）。
        current: u64,
    },
    /// 提交中止（IO / 序列化失败）。`msg` 只进日志，不进 HTTP 响应体。
    Io {
        /// 人类可读原因（含写入器与路径）。
        msg: String,
    },
}

impl std::fmt::Display for CommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommitError::Conflict { expected, current } => write!(
                f,
                "世代冲突：期望 revision={expected}，磁盘当前 revision={current}"
            ),
            CommitError::Io { msg } => write!(f, "{msg}"),
        }
    }
}

/// 提交失败计数（`/api/status.state_persist.failed_commits`）。
static FAILED_COMMITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 累计的**提交中止**次数（进程内；不持久化 —— 它是运行态指标，不是状态）。
pub fn failed_commits() -> u64 {
    FAILED_COMMITS.load(std::sync::atomic::Ordering::Relaxed)
}

/// `/api/status.state_persist` 的数据源。
///
/// **只做读盘 + 一次 `stat`**（不校验全部 part 的摘要 —— 那是 `load()` 的活，
/// 不在状态端点的热路径上）。`parts[].sha256` 来自 `commit.json`（**记录值**），
/// `bytes`/`mtime_s` 来自**现场 `stat`**⇒ 两者不一致时状态端点就能看出来。
///
/// **[（，）]**新增 `load_state` / `serving_revision` /
/// `broken_revision` / `torn` / `torn_reason`： 把启动四态的结论**只写进日志**，
/// 于是 `RolledBack`/`Torn` 时端点照报"被拒绝的世代"与 `note="统一事务已启用"`
/// ⇒ **端点无法区分健康 / 已回退 / Torn**（而 `parts[]` 正是文档承诺的判据）。
/// 现在结论由调用方（`main()`）在启动时算好并传入。
pub fn persist_info(
    dir: &Path,
    store: Option<&StateStore>,
    enabled: bool,
    note: &str,
    load_state: Option<&crate::state::LoadStateInfo>,
) -> serde_json::Value {
    let dir_s = dir.to_string_lossy().to_string();
    let ls_kind = load_state.map(|l| l.kind).unwrap_or("Unknown");
    let torn = load_state.map(|l| l.is_torn()).unwrap_or(false);
    let serving = load_state.and_then(|l| l.serving_revision);
    let broken = load_state.and_then(|l| l.broken_revision);
    let torn_reason = load_state.and_then(|l| l.torn_reason.clone());
    // **serving_revision**优先用 store 的**实时**值（提交后推进）；
    // 启动快照只作为 store 尚未 load/未启用时的兜底。
    let live_serving = store.and_then(|st| st.serving_revision()).or(serving);
    let Some(store) = store else {
        return serde_json::json!({
                   "enabled": enabled,
                   "state_dir": dir_s,
                   "revision": serde_json::Value::Null,
        // 契约是 18 键（INTERFACE §3.4，当前）；
        // 空态显式下发 null/[]，键集恒 18（脚本/前端按固定键集解析不再判"字段缺失"）。
                   "writer": serde_json::Value::Null,
                   "parts": [],
        // 键集恒 18（空态下发 []，不省略）。
                   "missing_parts": [],
                   "prev_generation_ok": false,
                   "history_generations": [],
                   "failed_commits": failed_commits(),
                   "load_state": ls_kind,
                   "serving_revision": live_serving,
                   "broken_revision": broken,
                   "torn": torn,
                   "torn_reason": torn_reason,
                   "note": note,
               });
    };
    let cur = store.snapshot();
    // 把"记录里有、盘上没有"的 part 纳入状态端点。
    // 这里复用下面已经要做的 `stat`，不额外读文件/算摘要（状态端点 1 s 轮询）。
    let mut missing_parts: Vec<String> = Vec::new();
    let parts: Vec<serde_json::Value> = match &cur {
        Some(c) => c
            .parts
            .iter()
            .map(|p| {
                let md = fs::metadata(p.pathbuf()).ok();
                if md.is_none() {
                    missing_parts.push(p.path.clone());
                }
                serde_json::json!({
                    "path": p.path,
                    "sha256": p.sha256,
                    "bytes": md.as_ref().map(|m| m.len()).unwrap_or(0),
                    "mtime_s": md
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                })
            })
            .collect(),
        None => Vec::new(),
    };
    serde_json::json!({
           "enabled": enabled,
           "state_dir": dir_s,
    // `revision` 仍是**原始提交点**的世代（保留的字段语义），
    // 而读方"**实际服务**的世代"在 `serving_revision`（回退后两者不同）。
           "revision": cur.as_ref().map(|c| c.revision),
           "writer": cur.as_ref().map(|c| c.writer.clone()),
           "parts": parts,
           "missing_parts": missing_parts,
           "prev_generation_ok": store.prev_generation_ok(),
           "history_generations": store.history_generations(),
           "failed_commits": failed_commits(),
           "load_state": ls_kind,
           "serving_revision": live_serving,
           "broken_revision": broken,
           "torn": torn,
           "torn_reason": torn_reason,
           "note": note,
       })
}

/// **提交中止时可安全丢弃的在途变更**（供 IO 失败 ⇒ 回滚内存用）。
///
/// 调用方在取到 [`state_txn`] 之后、调用 [`commit_droppable`] 之前先产出一份它
/// （`pending()`），提交返回 [`CommitError::Io`] 时用 `restore()` 把内存态复位。
/// 取在**锁内**产出，因此不会被并发写者污染。
pub struct ChangeLedger {
    undo: Vec<Box<dyn FnOnce() + Send>>,
}

impl ChangeLedger {
    /// 空账本。
    pub fn new() -> Self {
        Self { undo: Vec::new() }
    }

    /// 追加一个撤销动作（**逆序执行**，先记的先撤销 = 依赖顺序安全）。
    pub fn push<F: FnOnce() + Send + 'static>(&mut self, f: F) {
        self.undo.push(Box::new(f));
    }

    /// 是否有在途变更。
    pub fn is_empty(&self) -> bool {
        self.undo.is_empty()
    }

    /// 执行全部撤销（逆序）。
    pub fn restore(self) {
        for f in self.undo.into_iter().rev() {
            f();
        }
    }
}

impl Default for ChangeLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// **统一提交**把 `plan` 里的全部 part 作为**一个世代**原子提交。
///
/// 返回新 `revision`。失败时：
/// * [`CommitError::Conflict`] ⇒ **没有写盘**（客户端可重读重试）；
/// * [`CommitError::Io`] ⇒ **提交中止**，`failed_commits` +1，**上一代完好**
///   （`*.tmp` 可能残留，但读方从不读它们，且下次启动 `cleanup_stale_tmp()` 清理）。
///
/// **调用方必须持有 [`state_txn`]**（这是纪律，不是本函数的运行时校验）。
/// `plan` 为空 ⇒ 只记核验直接返回当前世代（不产生新提交）。
pub fn commit_droppable(
    store: &StateStore,
    writer: &str,
    plan: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<Option<Commit>, CommitError> {
    if plan.is_empty() {
        return Ok(None);
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let now_s = now_ms / 1000;
    let c = store.commit(plan, writer, now_ms, now_s).map_err(|e| {
        FAILED_COMMITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        CommitError::Io {
            msg: format!(
                "**持久化提交中止**（writer={writer}，state={}，{} 个 part）：{e} \
                 —— 本次世代**未提交**，上一代仍然完好（读方看到的仍是上一代）",
                store.dir().display(),
                plan.len()
            ),
        }
    })?;
    // 核验元信息（**提交成功之后**写；它是旁路证据，不是提交点的一部分）。
    if let Err(e) = write_meta(store, &c) {
        tracing::warn!(
            revision = c.revision,
            error = %e,
            "提交成功但核验元信息 history/<rev>.meta.json 写失败（不影响一致性，只影响核验）"
        );
    }
    Ok(Some(c))
}

/// `history/<rev>.meta.json` 的**线上形状**（借用式 `Serialize`，**性能项**）。
///
/// # 为什么不用 `serde_json::json!({...})`
///
/// –实现是"先造 `Value` 树、再 `to_vec_pretty`"：每个 part 会
/// ①新建一个 `Value::Object`（`Map` 扩容）、②`"path"`/`"sha256"` **各克隆一次
/// `String`**、③再被序列化一遍。核验元信息是**每次提交**都要写的文件，part 数
/// 随 `state_dir` 的 part 增长（config + rules + 各订阅）⇒ 纯属可省的分配。
///
/// 现在：直接借用 `Commit` 里的字段序列化，**不建 `Value` 树、不克隆任何 `String`**。
///
/// # 为什么字段顺序是"字母序"而不是逻辑序
///
/// `serde_json` 的 `Map` 在本工作区**没有**开 `preserve_order`（是 `BTreeMap`）⇒
/// 因此这里刻意按字母序声明（`committed_at` / `parts` / `revision` / `writer`，
/// 该等价性由 `commit_meta_body_is_byte_identical_to_legacy_json_macro` 单测钉死
/// （若哪天有人给 `serde_json` 打开 `preserve_order`，那条单测会立刻变红）。
#[derive(Serialize)]
struct CommitMetaRef<'a> {
    committed_at: u64,
    parts: Vec<CommitPartRef<'a>>,
    revision: u64,
    writer: &'a str,
}

/// 单个 part 的借用视图（字段顺序见 [`CommitMetaRef`] 的说明）。
#[derive(Serialize)]
struct CommitPartRef<'a> {
    bytes: u64,
    path: &'a str,
    /// 非 UTF-8 路径的原始字节（十六进制），与 `commit.json` 同口径。
    #[serde(skip_serializing_if = "Option::is_none")]
    path_hex: Option<&'a str>,
    sha256: &'a str,
}

/// `history/<rev>.meta.json` 的**唯一**序列化实现（`write_meta` 与单测共用）。
fn commit_meta_body(c: &Commit) -> std::io::Result<Vec<u8>> {
    let meta = CommitMetaRef {
        committed_at: c.committed_at,
        parts: c
            .parts
            .iter()
            .map(|p| CommitPartRef {
                bytes: p.bytes,
                path: &p.path,
                path_hex: p.path_hex.as_deref(),
                sha256: &p.sha256,
            })
            .collect(),
        revision: c.revision,
        writer: &c.writer,
    };
    serde_json::to_vec_pretty(&meta).map_err(std::io::Error::other)
}

/// 写 `history/<rev>.meta.json`（写者身份 + 时间 + part 摘要）。
///
/// 位置：`state/history/`（与世代目录同级），而不是 `state/` 根 —— 「新块/新文件
/// 不得占据 `commit.json` 的位置」。
fn write_meta(store: &StateStore, c: &Commit) -> std::io::Result<()> {
    let dir = store.dir().join("history");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.meta.json", c.revision));
    atomic_write(&path, &commit_meta_body(c)?)
}

/// **回退**把当前世代替换为既有世代 `rev`（其 `commit.json` + part 副本都已在
/// `history/<rev>/` 里）。返回被替换掉（被判定为损坏/回退）的早期世代号。
///
/// 只改提交点，不动 part 字节：读方据此改看 `history/<rev>/`。
pub fn rollback_generation(store: &StateStore, rev: u64) -> std::io::Result<u64> {
    let broken = store.current_revision().unwrap_or(0);
    let hdir = store.dir().join("history").join(rev.to_string());
    let mut c = store
        .read_commit_at(&hdir)
        .ok_or_else(|| std::io::Error::other(format!("既有世代 {rev} 无 commit.json")))?;
    c.rolled_back_from = Some(broken);
    store.replace_commit(&c)?;
    Ok(broken)
}

/// `*.tmp` 一律忽略 + 崩溃残留清理（`state/` **与各 part 目录**）+ 既有/核验补偿裁剪。
///
/// 生产启动序列：`open(state_dir, 2)` → **本函数**→ `load()`。
///
/// ① 清残留 `*.tmp`（覆盖全部 part 目录）；
/// ② `prune_history()`：补偿上一次提交**中途失败**时没跑的裁剪（世代目录 + `.meta.json`）。
/// 返回**清掉的 `*.tmp` 数量**（调用方据此打 INFO）。
pub fn startup_cleanup(store: &StateStore) -> usize {
    let n = store.cleanup_stale_tmp();
    let pruned = store.prune_history();
    if pruned > 0 {
        tracing::info!(
            pruned,
            state_dir = %store.dir().display(),
            "启动补偿裁剪：既有世代 / 核验 `.meta.json` 超过上限（上一次提交可能中途失败）"
        );
    }
    n
}

/// **迁移/离线写回后"重新锚定提交点"**。
///
/// # 为什么需要它
///
/// `config.json` 是提交点记录的一个 **part**，而运维习惯是**直接编辑真源文件**
/// （`ebpdns migrate-config` / `--export-legacy` / 手工编辑器都属这一类）。
/// 离线路径绕过 store 直接原子替换该文件 ⇒ 下一次启动 `load()` 校验失败
/// ⇒ `WARN 撕裂` / 无既有世代时甚至 **TORN**（实测）。这是**必然踩到**的路径。
///
/// 本函数把"外部改写"变成**受支持的操作**把当前 `commit.json` 的 part 摘要
/// **按磁盘现状重算**并原子写回（revision 不变、`writer` 追加 `+reanchor`）。
/// 语义上等价于"承认这次外部修改，把它纳入当前世代"。
///
/// 边界：
/// * 无 `commit.json`（Legacy）⇒ 无事可做，返回 `Ok(false)`；
/// * part 文件**缺失**⇒ 跳过该 part（不伪造摘要），返回 `Ok(true)` 但记 WARN；
/// * 任何 IO 失败 ⇒ `Err`，调用方应报错（**不要**静默）。
pub fn reanchor_commit_after_external_write(
    store: &StateStore,
    writer_suffix: &str,
) -> std::io::Result<bool> {
    let Some(mut c) = store.read_commit() else {
        return Ok(false);
    };
    let mut changed = 0usize;
    let mut missing: Vec<String> = Vec::new();
    let mut metas: Vec<PartMeta> = Vec::with_capacity(c.parts.len());
    for p in &c.parts {
        match fs::read(p.pathbuf()) {
            Ok(b) => {
                let sha = sha256_hex(&b);
                let bytes = b.len() as u64;
                if sha != p.sha256 || bytes != p.bytes {
                    changed += 1;
                }
                metas.push(PartMeta::new(&p.pathbuf(), &b));
            }
            Err(e) => {
                missing.push(format!("{}（{e}）", p.path));
                metas.push(p.clone());
            }
        }
    }
    if !missing.is_empty() {
        tracing::warn!(
            missing = ?missing,
            "重新锚定提交点时发现 part **缺失**这些 part 的摘要保持原记录（不伪造）；\
             请确认文件是否被误删"
        );
    }
    if changed == 0 && missing.is_empty() {
        return Ok(false); // 磁盘与提交点已一致 ⇒ 无需重锚。
    }
    metas.sort_by(|a, b| a.path.cmp(&b.path));
    c.parts = metas;
    c.writer = format!("{}+{writer_suffix}", c.writer);
    store.replace_commit(&c)?;
    tracing::info!(
        revision = c.revision,
        changed,
        writer = %c.writer,
        "**已把外部改写重新锚定到当前提交点**（part 摘要按磁盘现状重算；revision 不变）\
         ⇒ 下一次启动不会再把它判成撕裂"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ebpdns-state-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// serving_revision**提交成功**不等于**已服务 —— 只有显式
    /// `mark_serving_current()`（各写者在“索引已就绪”处调用）才推进；`load()` 按
    /// Committed/RolledBack 初始化，Torn/Legacy 为 None。
    #[test]
    fn m248_serving_revision_tracks_apply_not_commit() {
        let d = tmpdir("serving");
        fs::create_dir_all(&d).unwrap();
        let st = StateStore::open(&d, 3).unwrap();
        let p1 = parts(
            &d,
            &[
                ("config.json", json!({"a": 1})),
                ("rules.json", json!({"rules": []})),
            ],
        );
        let c1 = st.commit(&p1, "test", 1_000, 1).unwrap();
        assert!(matches!(st.load(), LoadState::Committed(_)));
        assert_eq!(
            st.serving_revision(),
            Some(c1.revision),
            "启动后 serving = 当前世代"
        );
        // 新提交但尚未 mark（模拟“已提交、索引还没重建好”）⇒ serving 不得前进。
        let c2 = st.commit(&p1, "test", 2_000, 2).unwrap();
        assert_eq!(
            st.serving_revision(),
            Some(c1.revision),
            "mark_serving_current 之前不得自称已服务新世代"
        );
        assert_eq!(st.mark_serving_current(), Some(c2.revision));
        assert_eq!(st.serving_revision(), Some(c2.revision));
        // 状态端点读的是**实时**值，不是启动快照。
        let info = persist_info(&d, Some(&st), true, "note", None);
        assert_eq!(info["serving_revision"], json!(c2.revision));
        assert_eq!(info["revision"], json!(c2.revision));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn m248_aud02_config_only_commit_keeps_rules_required() {
        let d = tmpdir("aud02");
        fs::create_dir_all(&d).unwrap();
        let st = StateStore::open(&d, 2).unwrap();
        let p1 = parts(
            &d,
            &[
                ("config.json", json!({"a": 1})),
                ("rules.json", json!({"rules": []})),
            ],
        );
        let c1 = st.commit(&p1, "test", 1_000, 1).unwrap();
        assert!(c1.parts.iter().any(|p| p.path.ends_with("/rules.json")));
        // config-only：plan 里故意不带 rules.json
        let p2 = parts(&d, &[("config.json", json!({"a": 2}))]);
        let c2 = st.commit(&p2, "test", 2_000, 2).unwrap();
        assert!(
            c2.parts.iter().any(|p| p.path.ends_with("/rules.json")),
            "config-only 提交必须自动带上 rules.json：{:?}",
            c2.parts.iter().map(|p| &p.path).collect::<Vec<_>>()
        );
        // 真源被删：verify 必须失败，load 不得报 Committed。
        fs::remove_file(d.join("rules.json")).unwrap();
        assert!(
            st.verify(&c2, None).is_err(),
            "rules.json 被删后 verify 必须失败"
        );
        assert!(
            !matches!(st.load(), LoadState::Committed(_)),
            "rules.json 被删后 load 不得报 Committed"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// 较新的 `rules_sub.json`（否则早期 config + 新订阅 = 混合世代）。
    #[test]
    fn m248_aud06_rollback_removes_newer_live_subscription_file() {
        let d = tmpdir("aud06");
        fs::create_dir_all(&d).unwrap();
        let st = StateStore::open(&d, 3).unwrap();
        let p1 = parts(
            &d,
            &[
                ("config.json", json!({"a": 1})),
                ("rules.json", json!({"rules": []})),
            ],
        );
        st.commit(&p1, "test", 1_000, 1).unwrap();
        let mut p2 = parts(
            &d,
            &[
                ("config.json", json!({"a": 2})),
                ("rules.json", json!({"rules": []})),
            ],
        );
        p2.insert(
            d.join("rules_sub.json"),
            StateStore::json_bytes(&json!({"subscriptions": []})),
        );
        st.commit(&p2, "test", 2_000, 2).unwrap();
        assert!(d.join("rules_sub.json").is_file());
        // 改坏当前世代 config ⇒ 回退到 rev1（rev1 没有 rules_sub.json）
        fs::write(d.join("config.json"), b"{}").unwrap();
        assert!(matches!(st.load(), LoadState::RolledBack { .. }));
        assert!(
            !d.join("rules_sub.json").exists(),
            "回退后必须清理不在回退世代的 live rules_sub.json"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn m248_aud10_prev_generation_cache_invalidated_on_commit() {
        let d = tmpdir("aud10");
        fs::create_dir_all(&d).unwrap();
        let st = StateStore::open(&d, 3).unwrap();
        assert!(!st.prev_generation_ok(), "无既有世代 ⇒ false");
        let p1 = parts(
            &d,
            &[
                ("config.json", json!({"a": 1})),
                ("rules.json", json!({"rules": []})),
            ],
        );
        st.commit(&p1, "test", 1_000, 1).unwrap();
        assert!(!st.prev_generation_ok(), "仍无既有世代 ⇒ false");
        st.commit(&p1, "test", 2_000, 2).unwrap();
        assert!(
            st.prev_generation_ok(),
            "有完好既有世代 ⇒ true（缓存必须已失效）"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// **`/api/status.state_persist` 的键集必须恒为 18
    /// （INTERFACE §3.4）。`persist_info` 负责其中 15 键（空态补 `writer:null`、
    /// `missing_parts:[]`），`state_persist_json` 再追加
    /// `lock_held`/`lock_note`/`rule_source_unreadable` 三键 ⇒ 15 + 3 = 18。
    ///  空态漏 `writer` ⇒ 16； 及以前无 `missing_parts` ⇒ 17。
    #[test]
    fn persist_info_disabled_state_keeps_writer_null() {
        let v = persist_info(
            Path::new("/tmp/ebpdns-state-none"),
            None,
            true,
            "note",
            None,
        );
        let o = v.as_object().expect("state_persist 必须是对象");
        assert_eq!(o.len(), 15, "persist_info 空态必须 15 键：{o:?}");
        assert!(o.contains_key("writer"), "缺 writer 键：{o:?}");
        assert_eq!(o["writer"], json!(null));
        assert_eq!(o["missing_parts"], json!([]));
    }

    /// 单一目录布局（全部 part 与 commit.json 同目录）。
    fn parts(dir: &Path, pairs: &[(&str, serde_json::Value)]) -> BTreeMap<PathBuf, Vec<u8>> {
        pairs
            .iter()
            .map(|(k, v)| (dir.join(k), StateStore::json_bytes(v)))
            .collect()
    }

    /// **（B9）同进程微基准**`history/<rev>.meta.json` 的两种写法 ——
    /// 早期：`json!` 造 `Value` 树（每 part 克隆 2 个 `String`）再序列化；
    /// 新：借用式 `Serialize` 结构直接序列化（**零 `String` 克隆**）。
    ///
    /// 显式运行：`cargo test --release -p ebpdns-server --lib bench_commit_meta -- --ignored --nocapture`
    #[test]
    #[ignore = "微基准：需显式 --ignored --nocapture 运行"]
    fn bench_commit_meta_body_legacy_vs_borrowed() {
        use std::time::Instant;
        // 4 个 part = 生产典型的规模（config + rules + 订阅 meta）。
        let mut parts = Vec::new();
        for i in 0..4 {
            parts.push(PartMeta {
                path: format!("/var/lib/ebpdns/state/part-{i}.json"),
                path_hex: None,
                sha256: format!("{:x}", i).repeat(64)[..64].to_string(),
                bytes: 1000 + i as u64,
            });
        }
        let c = Commit {
            revision: 7000,
            writer: "api".to_string(),
            committed_at: 1_760_000_000,
            rolled_back_from: None,
            parts,
        };
        let n = 20000;
        let mut ta = Vec::with_capacity(n);
        let mut tb = Vec::with_capacity(n);
        for _ in 0..n {
            let t0 = Instant::now();
            let legacy = serde_json::json!({
                "revision": c.revision,
                "writer": c.writer,
                "committed_at": c.committed_at,
                "parts": c.parts.iter().map(|p| serde_json::json!({
                    "path": p.path, "sha256": p.sha256, "bytes": p.bytes,
                })).collect::<Vec<_>>(),
            });
            std::hint::black_box(serde_json::to_vec_pretty(&legacy).unwrap());
            ta.push(t0.elapsed().as_nanos() as f64 / 1000.0);

            let t1 = Instant::now();
            std::hint::black_box(commit_meta_body(&c).unwrap());
            tb.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }
        let pct = |v: &mut Vec<f64>, p: f64| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let k = ((v.len() - 1) as f64 * p / 100.0) as usize;
            v[k.min(v.len() - 1)]
        };
        let (a50, a99) = (pct(&mut ta, 50.0), pct(&mut ta, 99.0));
        let (b50, b99) = (pct(&mut tb, 50.0), pct(&mut tb, 99.0));
        assert_eq!(
            commit_meta_body(&c).unwrap().len(),
            serde_json::to_vec_pretty(&serde_json::json!({
                "revision": c.revision, "writer": c.writer, "committed_at": c.committed_at,
                "parts": c.parts.iter().map(|p| serde_json::json!({
                    "path": p.path, "sha256": p.sha256, "bytes": p.bytes })).collect::<Vec<_>>(),
            }))
            .unwrap()
            .len()
        );
        println!(
            "\n[B9/meta] parts=4 iters={n}\n  A json!树  : p50={a50:.2}us p99={a99:.2}us\n  B 借用式   : p50={b50:.2}us p99={b99:.2}us\n  ratio = {:.2}x",
            if b50 > 0.0 { a50 / b50 } else { 0.0 }
        );
    }

    /// `history/<rev>.meta.json` 的**线上字节**必须与
    /// – `json!` 实现**逐位相同**—— 这是"只省分配、不改语义"的护栏。
    ///
    /// 作为**参照物**它同时钉死"键序 = 字母序"这一前提（`serde_json::Map` 是
    /// `BTreeMap`；若有人给 serde_json 打开 `preserve_order`，本用例立刻变红）。
    #[test]
    fn commit_meta_body_is_byte_identical_to_legacy_json_macro() {
        let c = Commit {
            revision: 7000,
            writer: "cli:migrate-config".to_string(),
            committed_at: 1_760_000_000,
            rolled_back_from: None,
            parts: vec![
                PartMeta {
                    path: "/etc/ebpdns/config.json".to_string(),
                    path_hex: None,
                    sha256: "a".repeat(64),
                    bytes: 7919,
                },
                PartMeta {
                    path: "/var/lib/ebpdns/state/rules.json".to_string(),
                    path_hex: None,
                    sha256: "b".repeat(64),
                    bytes: 0,
                },
            ],
        };
        // ---- 参照物：的实现（**逐字照抄**，不要"顺手优化"这里）----
        let legacy = serde_json::json!({
            "revision": c.revision,
            "writer": c.writer,
            "committed_at": c.committed_at,
            "parts": c.parts.iter().map(|p| serde_json::json!({
                "path": p.path, "sha256": p.sha256, "bytes": p.bytes,
            })).collect::<Vec<_>>(),
        });
        let legacy_body = serde_json::to_vec_pretty(&legacy).unwrap();
        let now_body = commit_meta_body(&c).unwrap();
        assert_eq!(
            now_body, legacy_body,
            "meta.json 的字节必须与  逐位相同（只允许减少分配，不允许改形状/键序）"
        );
        // 正向断言：键序确为字母序（不是声明顺序的巧合之外的东西）。
        let text = String::from_utf8(now_body).unwrap();
        let i_ca = text.find("\"committed_at\"").expect("committed_at");
        let i_pa = text.find("\"parts\"").expect("parts");
        let i_re = text.find("\"revision\"").expect("revision");
        let i_wr = text.find("\"writer\"").expect("writer");
        assert!(
            i_ca < i_pa && i_pa < i_re && i_re < i_wr,
            "顶层键必须是字母序 committed_at < parts < revision < writer"
        );
        assert_eq!(text.matches("\"bytes\"").count(), 2, "每个 part 三个键");
    }

    /* ============  ============ */

    /// 参考实现（**逐字照抄**）：`read_commit()` 在 `filter` 闭包里 ⇒
    /// 每个既有世代都要重读一遍当前的 `commit.json`，选中的世代还会再读一次。
    fn legacy_prev_generation_ok(s: &StateStore) -> bool {
        let Some(rev) = s
            .history_generations()
            .into_iter()
            .filter_map(|r| {
                let hdir = s.dir.join("history").join(r.to_string());
                s.read_commit_at(&hdir).map(|c| (r, c))
            })
            .filter(|(r, _)| s.read_commit().map(|c| *r < c.revision).unwrap_or(true))
            .map(|(r, _)| r)
            .max()
        else {
            return false;
        };
        let hdir = s.dir.join("history").join(rev.to_string());
        match s.read_commit_at(&hdir) {
            Some(c) => s.verify(&c, Some(rev)).is_ok(),
            None => false,
        }
    }

    /// `prev_generation_ok` 的**返回值**必须与 逐位相同 ——
    /// 只允许少读几遍 `commit.json`，不允许改判据。覆盖全部分支：
    /// 空目录 / 只有一个世代（无既有）/ 两代 / 最老世代被裁剪 / 既有 part 内容损坏 /
    /// 当前提交点缺失 / 既有目录里缺 `commit.json` 的"孤儿"目录。
    #[test]
    fn prev_generation_ok_is_unchanged_by_hoisting() {
        // ① 全新目录：无提交点、无既有 ⇒ false
        let d = tmpdir("pgo-fresh");
        let s = StateStore::open(&d, 2).unwrap();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
        assert!(!s.prev_generation_ok(), "无回退点必须如实报 false");

        // ② 第一次提交：既有为空 ⇒ false（两实现一致）
        let plan1 = parts(&d, &[("config.json", json!({"a": 1}))]);
        s.commit(&plan1, "test", 1000, 1).unwrap();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
        assert!(!s.prev_generation_ok(), "只有一个世代 ⇒ 没有可回退的上一代");

        // ③ 第二次提交 ⇒ history/1000 出现，回退点为 1000 ⇒ true
        let plan2 = parts(&d, &[("config.json", json!({"a": 2}))]);
        s.commit(&plan2, "test", 2000, 2).unwrap();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
        assert!(s.prev_generation_ok(), "上一代完好 ⇒ true");

        // ④ 第三次提交 ⇒ 既有 {1000, 2000}，选最新的 2000
        let plan3 = parts(&d, &[("config.json", json!({"a": 3}))]);
        s.commit(&plan3, "test", 3000, 3).unwrap();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
        assert!(s.prev_generation_ok());

        // ⑤ 既有目录里出现"缺 commit.json"的孤儿目录 ⇒ 两实现都跳过它
        fs::create_dir_all(d.join("history").join("1500")).unwrap();
        s.invalidate_prev_ok();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));

        // ⑥ 最新既有世代的 part 内容损坏 ⇒ 两实现都 false（判据仍是 verify）
        // 注意既有布局是 `history/<rev>/parts/<part 的绝对路径去掉前导 />`
        // （`hist_part_path`）⇒ 用 API 反解，不要手拼。
        let hist2000 = s
            .read_commit_at(&d.join("history").join("2000"))
            .expect("history/2000/commit.json");
        let victim = s.hist_part_path(2000, &hist2000.parts[0].pathbuf());
        let before = fs::read(&victim).unwrap();
        if fs::write(&victim, b"{\"a\": 999}").is_ok() {
            s.invalidate_prev_ok();
            assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
            assert!(!s.prev_generation_ok(), "回退点内容损坏 ⇒ false");
            fs::write(&victim, &before).unwrap();
            s.invalidate_prev_ok();
            assert!(s.prev_generation_ok(), "还原后 ⇒ true（判据无副作用）");
        }

        let commit_json = d.join("commit.json");
        let saved = fs::read(&commit_json).unwrap();
        fs::remove_file(&commit_json).unwrap();
        s.invalidate_prev_ok();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
        assert!(s.prev_generation_ok(), "无当前提交点 ⇒ 既有世代全部可回退");
        fs::write(&commit_json, &saved).unwrap();
        s.invalidate_prev_ok();
        assert_eq!(s.prev_generation_ok(), legacy_prev_generation_ok(&s));
    }

    /// **（B3）同进程微基准**`/api/status.state_persist` 里 `prev_generation_ok`
    /// 的两种读法（A = 闭包内 `read_commit()`；B = 一次快照）。
    ///
    /// 显式运行：
    /// `cargo test --release -p ebpdns-server --lib bench_prev_generation_ok -- --ignored --nocapture`
    #[test]
    #[ignore = "微基准：需显式 --ignored --nocapture 运行"]
    fn bench_prev_generation_ok_legacy_vs_hoisted() {
        use std::time::Instant;
        // 生产规模：4 个 part（config ~8 KB + rules + 2 个订阅材料）、history_keep=2。
        let d = tmpdir("pgo-bench");
        let s = StateStore::open(&d, 2).unwrap();
        let big: String = "x".repeat(8 * 1024);
        for i in 0..3u64 {
            let p = parts(
                &d,
                &[
                    ("config.json", json!({"blob": big, "rev": i})),
                    (
                        "rules.json",
                        json!({"rules": [{"id": "r1", "match": "a.example"}]}),
                    ),
                    (
                        "sub-meta.json",
                        json!({"id": "sub-1", "etag": format!("e{i}")}),
                    ),
                    (
                        "neg.json",
                        json!({"neg": [{"name": "n.example", "ttl": 60}]}),
                    ),
                ],
            );
            s.commit(&p, "api", 1000 * (i + 1), i + 1).unwrap();
        }
        let gens = s.history_generations();
        assert_eq!(gens.len(), 2, "history_keep=2 ⇒ 两个既有世代");
        let n = 2000;
        let mut ta = Vec::with_capacity(n);
        let mut tb = Vec::with_capacity(n);
        for _ in 0..n {
            let t0 = Instant::now();
            std::hint::black_box(legacy_prev_generation_ok(&s));
            ta.push(t0.elapsed().as_nanos() as f64 / 1000.0);

            let t1 = Instant::now();
            std::hint::black_box(s.prev_generation_ok());
            tb.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }
        let pct = |v: &mut Vec<f64>, p: f64| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let k = ((v.len() - 1) as f64 * p / 100.0) as usize;
            v[k.min(v.len() - 1)]
        };
        let (a50, a99, b50, b99) = (
            pct(&mut ta, 50.0),
            pct(&mut ta, 99.0),
            pct(&mut tb, 50.0),
            pct(&mut tb, 99.0),
        );
        println!(
            "\n[B3/prev_generation_ok] parts=4 hist={:?} iters={n}\n  \
             A p50={a50:8.2}us p99={a99:8.2}us\n  \
             B （一次快照）          : p50={b50:8.2}us p99={b99:8.2}us\n  \
             ratio = {:.2}x  (省 {:.1}%)",
            gens,
            if b50 > 0.0 { a50 / b50 } else { 0.0 },
            if a50 > 0.0 {
                (a50 - b50) / a50 * 100.0
            } else {
                0.0
            }
        );
    }

    #[test]
    fn fresh_dir_is_legacy_and_first_commit_is_committed() {
        let d = tmpdir("fresh");
        let s = StateStore::open(&d, 2).unwrap();
        assert_eq!(
            s.load(),
            LoadState::Legacy,
            "无 commit.json ⇒ Legacy（可迁移）"
        );
        assert_eq!(s.current_revision(), None);
        let c = s
            .commit(
                &parts(&d, &[("config.json", json!({"a": 1}))]),
                "test",
                1000,
                1,
            )
            .unwrap();
        assert_eq!(c.revision, 1000);
        assert_eq!(c.parts.len(), 1);
        assert_eq!(c.parts[0].sha256.len(), 64, "SHA-256 十六进制 = 64 字符");
        match s.load() {
            LoadState::Committed(x) => assert_eq!(x.revision, 1000),
            other => panic!("expected Committed, got {other:?}"),
        }
    }

    /// **跨目录用例**（裁决 1 的直接要求）：`config.json` 在"`/etc` 形"目录、
    /// `rules.json` 与 `commit.json` 在 state 目录 —— 两者是**不同目录**。
    #[test]
    fn cross_directory_parts_are_committed_atomically() {
        let etc = tmpdir("xd-etc");
        let state = tmpdir("xd-state");
        fs::create_dir_all(&etc).unwrap();
        let s = StateStore::open(&state, 2).unwrap();
        let mut p: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        p.insert(
            etc.join("config.json"),
            StateStore::json_bytes(&json!({"ttl": 300})),
        );
        p.insert(
            state.join("rules.json"),
            StateStore::json_bytes(&json!({"rules": []})),
        );
        let c = s.commit(&p, "api", 1000, 1).unwrap();
        assert_eq!(c.parts.len(), 2);
        // commit.json 在 state/，但它记录的是**绝对路径**（可以指向 /etc）
        assert!(c
            .parts
            .iter()
            .any(|x| x.path.ends_with("/config.json") && x.path.starts_with('/')));
        assert!(matches!(s.load(), LoadState::Committed(_)));
        // 撕裂检测跨目录同样有效：改掉 /etc 里的 part ⇒ 回退
        s.commit(&p, "api", 2000, 2).unwrap();
        fs::write(etc.join("config.json"), b"{\"ttl\": 999}").unwrap();
        match s.load() {
            LoadState::RolledBack { broken, restored } => {
                assert_eq!(broken, 2000);
                assert_eq!(restored.revision, 1000);
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
    }

    #[test]
    fn commit_is_multi_part_and_manifest_records_every_part() {
        let d = tmpdir("multi");
        let s = StateStore::open(&d, 2).unwrap();
        let c = s
            .commit(
                &parts(
                    &d,
                    &[
                        ("config.json", json!({"ttl": 300})),
                        ("rules.json", json!({"rules": []})),
                        ("subscriptions.json", json!([])),
                    ],
                ),
                "api",
                2000,
                2,
            )
            .unwrap();
        assert_eq!(c.parts.len(), 3);
        let names: Vec<String> = c
            .parts
            .iter()
            .map(|p| p.path.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["config.json", "rules.json", "subscriptions.json"]
        );
        for p in &c.parts {
            let body = s.read_part(&p.pathbuf()).unwrap();
            assert_eq!(body.len() as u64, p.bytes);
            assert_eq!(sha256_hex(&body), p.sha256);
        }
    }

    /// 回退必须把 history parts **真正写回 live**并复验，
    /// 而不是只返回一个 `RolledBack` 状态继续服务混合世代。
    #[test]
    fn p1_10_rollback_restores_live_parts_and_commit_point() {
        let d = tmpdir("p110");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(
                &d,
                &[
                    ("config.json", json!({"v": 1})),
                    ("rules.json", json!({"rules": [1]})),
                ],
            ),
            "w",
            1000,
            1,
        )
        .unwrap();
        s.commit(
            &parts(
                &d,
                &[
                    ("config.json", json!({"v": 2})),
                    ("rules.json", json!({"rules": [2]})),
                ],
            ),
            "w",
            2000,
            2,
        )
        .unwrap();
        // 模拟"commit.json 已指向新世代，但 live rules 只 renamed 了一半"的撕裂：
        fs::write(
            d.join("rules.json"),
            StateStore::json_bytes(&json!({"rules": [2]})),
        )
        .unwrap();
        fs::write(
            d.join("config.json"),
            StateStore::json_bytes(&json!({"v": 2})),
        )
        .unwrap();
        // 把 rules 改成与提交点记录的 sha 不符（真正的"内容损坏"）。
        fs::write(
            d.join("rules.json"),
            StateStore::json_bytes(&json!({"rules": [9]})),
        )
        .unwrap();
        // 模拟安装口径（`install -m 0640`）—— 回退写回必须保留它，
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(d.join("config.json"), fs::Permissions::from_mode(0o640)).unwrap();
        }
        match s.load() {
            LoadState::RolledBack { broken, restored } => {
                assert_eq!(broken, 2000);
                assert_eq!(restored.revision, 1000);
                // live parts 必须已经恢复成 rev1000 的内容。
                assert_eq!(
                    s.read_part(&d.join("config.json")).unwrap(),
                    StateStore::json_bytes(&json!({"v": 1})),
                    "live config 必须恢复为既有世代"
                );
                assert_eq!(
                    s.read_part(&d.join("rules.json")).unwrap(),
                    StateStore::json_bytes(&json!({"rules": [1]})),
                    "live rules 必须恢复为既有世代"
                );
                // 回退写回 live part 必须**保留 0640**。
                {
                    use std::os::unix::fs::PermissionsExt;
                    let m = fs::metadata(d.join("config.json"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(m, 0o640, "回退恢复不得把 config.json 放宽成 0644");
                }
                // 提交点也必须是恢复后的世代（读方不会再看到撕裂的 2000）。
                assert_eq!(s.current_revision(), Some(1000));
                assert!(s.verify(&restored, None).unwrap().is_empty());
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
    }

    #[test]
    fn torn_part_is_detected_and_rolled_back_to_previous_generation() {
        let d = tmpdir("torn");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(&d, &[("config.json", json!({"v": 1}))]),
            "w",
            1000,
            1,
        )
        .unwrap();
        s.commit(
            &parts(&d, &[("config.json", json!({"v": 2}))]),
            "w",
            2000,
            2,
        )
        .unwrap();
        fs::write(
            d.join("config.json"),
            StateStore::json_bytes(&json!({"v": 1})),
        )
        .unwrap();
        match s.load() {
            LoadState::RolledBack { broken, restored } => {
                assert_eq!(broken, 2000);
                assert_eq!(restored.revision, 1000);
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
    }

    /// **口径变更**part **缺失**⇒ 如实报告，但**不判撕裂**
    /// （理由与实测见 [`StateStore::verify`] 的文档）。
    ///
    /// 本用例原名 `missing_part_is_torn_and_falls_back`（行为）。
    /// 它锁的其实**不是**"内容损坏"，而是"**可选镜像**文件不存在" —— 那两件事必须分开：
    /// * 可选镜像不存在（本用例）⇒ `Committed` + `missing_parts()` 报出（**不**回退）；
    /// **必需**part（`config.json` / `rules.json`）不存在 ⇒ 回退 / Torn；
    /// **内容**不符（`def222_11_*` / `both_generations_broken_*`）⇒ 回退 / Torn。
    ///
    /// 原用例删的是 `rules.json`（规则真源）却断言
    /// `Committed`，正是"整份 required part 被删仍报健康"的缺陷；改用镜像
    /// `rules_local.json` 才符合 "镜像可删"语义。
    #[test]
    fn def222_11_missing_optional_mirror_is_reported_and_the_generation_stays_usable() {
        let d = tmpdir("missing");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(
                &d,
                &[
                    ("config.json", json!({"v": 1})),
                    ("rules.json", json!([])),
                    ("rules_local.json", json!({"rules": []})),
                ],
            ),
            "w",
            1000,
            1,
        )
        .unwrap();
        s.commit(
            &parts(
                &d,
                &[
                    ("config.json", json!({"v": 2})),
                    ("rules.json", json!([1])),
                    ("rules_local.json", json!({"rules": [1]})),
                ],
            ),
            "w",
            2000,
            2,
        )
        .unwrap();
        fs::remove_file(d.join("rules_local.json")).unwrap();
        match s.load() {
            LoadState::Committed(c) => assert_eq!(c.revision, 2000, "当前世代仍然可用"),
            other => panic!(
                "**可选镜像缺失不得判撕裂/回退**（在这里每次启动都误报『已回退上一代』）：\
                 {other:?}"
            ),
        }
        let missing = s.missing_parts();
        assert_eq!(missing.len(), 1, "缺失必须被如实报出：{missing:?}");
        assert!(missing[0].ends_with("rules_local.json"), "{missing:?}");
        // 同一事实必须进入 `/api/status.state_persist`。
        let info = persist_info(&d, Some(&s), true, "note", None);
        assert_eq!(
            info["missing_parts"],
            json!(missing),
            "state_persist.missing_parts 必须与 missing_parts() 同源"
        );
    }

    /// 删除**必需**part（`rules.json` 真源）
    #[test]
    fn required_rules_missing_rolls_back_or_torn() {
        let d = tmpdir("missing-required");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(
                &d,
                &[("config.json", json!({"v": 1})), ("rules.json", json!([]))],
            ),
            "w",
            1000,
            1,
        )
        .unwrap();
        s.commit(
            &parts(
                &d,
                &[("config.json", json!({"v": 2})), ("rules.json", json!([1]))],
            ),
            "w",
            2000,
            2,
        )
        .unwrap();
        fs::remove_file(d.join("rules.json")).unwrap();
        match s.load() {
            LoadState::RolledBack { broken, restored } => {
                assert_eq!(broken, 2000, "缺失的当前世代必须被拒绝");
                assert_eq!(restored.revision, 1000, "必须回退到含 rules.json 的上一代");
            }
            other => panic!("必需 part 缺失必须回退，实际 {other:?}"),
        }
        // 两代都缺 ⇒ 没有可信世代。
        fs::remove_file(
            d.join("history/1000/parts").join(
                d.join("rules.json")
                    .to_string_lossy()
                    .trim_start_matches('/'),
            ),
        )
        .unwrap();
        fs::remove_file(d.join("rules.json")).ok();
        match s.load() {
            LoadState::Torn { reason } => assert!(reason.contains("必需 part"), "{reason}"),
            other => panic!("两代都缺必需 part 必须 Torn，实际 {other:?}"),
        }
    }

    #[test]
    fn both_generations_broken_is_torn_and_reported() {
        let d = tmpdir("both");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(&d, &[("config.json", json!({"v": 1}))]),
            "w",
            1000,
            1,
        )
        .unwrap();
        s.commit(
            &parts(&d, &[("config.json", json!({"v": 2}))]),
            "w",
            2000,
            2,
        )
        .unwrap();
        fs::write(d.join("config.json"), b"{}").unwrap();
        fs::write(
            d.join("history/1000/parts").join(
                d.join("config.json")
                    .to_string_lossy()
                    .trim_start_matches('/'),
            ),
            StateStore::json_bytes(&json!({"v": 999})),
        )
        .unwrap();
        match s.load() {
            LoadState::Torn { reason } => assert!(reason.contains("config.json"), "{reason}"),
            other => panic!("expected Torn, got {other:?}"),
        }
    }

    #[test]
    fn history_is_pruned_to_the_configured_cap_but_keeps_at_least_one() {
        let d = tmpdir("prune");
        let s = StateStore::open(&d, 2).unwrap();
        for i in 1..=5u64 {
            s.commit(
                &parts(&d, &[("config.json", json!({"v": i}))]),
                "w",
                1000 * i,
                i,
            )
            .unwrap();
        }
        assert_eq!(s.history_generations(), vec![3000, 4000], "默认留 2 代");

        let d2 = tmpdir("prune1");
        let s2 = StateStore::open(&d2, 1).unwrap();
        for i in 1..=3u64 {
            s2.commit(
                &parts(&d2, &[("config.json", json!({"v": i}))]),
                "w",
                1000 * i,
                i,
            )
            .unwrap();
        }
        assert_eq!(
            s2.history_generations(),
            vec![2000],
            "上限 1 也必须保底 1 代（回退点）"
        );
    }

    #[test]
    fn next_revision_is_strictly_increasing_even_with_a_backwards_clock() {
        let d = tmpdir("rev");
        let s = StateStore::open(&d, 2).unwrap();
        let a = s
            .commit(&parts(&d, &[("config.json", json!({}))]), "w", 5000, 1)
            .unwrap();
        let b = s
            .commit(
                &parts(&d, &[("config.json", json!({"x": 1}))]),
                "w",
                4000,
                2,
            )
            .unwrap();
        assert!(
            b.revision > a.revision,
            "{:?} > {:?}",
            b.revision,
            a.revision
        );
        assert_eq!(b.revision, 5001);
    }

    /// **回归同一毫秒**连续提交必须得到不同 revision
    /// （早期 `next_revision` 在 `now_ms == cur` 时虽 +1，但两次 `commit` 之间若
    /// 磁盘读取滞后/回拨，仍可能复用同一世代；现在由进程内 `last_rev` 兜底）。
    #[test]
    fn same_millisecond_commits_get_strictly_increasing_revisions() {
        let d = tmpdir("rev-samems");
        let s = StateStore::open(&d, 2).unwrap();
        let mut revs = Vec::new();
        for i in 0..5u64 {
            let c = s
                .commit(
                    &parts(&d, &[("config.json", json!({"i": i}))]),
                    "w",
                    7000,
                    7,
                )
                .unwrap();
            revs.push(c.revision);
        }
        for w in revs.windows(2) {
            assert!(w[1] > w[0], "revision 必须严格单调：{revs:?}");
        }
        // 既有世代目录：keep=2 ⇒ 2 个不同 revision（不会互相覆盖）。
        let mut gens = s.history_generations();
        gens.sort_unstable();
        gens.dedup();
        assert_eq!(gens.len(), 2, "keep=2 应保留 2 个不同世代：{gens:?}");
    }

    #[test]
    fn commit_leaves_no_tmp_when_it_completes() {
        let d = tmpdir("tmp");
        let s = StateStore::open(&d, 2).unwrap();
        let p = parts(
            &d,
            &[("config.json", json!({"a": 1})), ("rules.json", json!([]))],
        );
        s.commit(&p, "w", 1000, 1).unwrap();
        s.commit(&p, "w", 2000, 2).unwrap();
        assert!(
            s.leftover_tmp().is_empty(),
            "正常提交不得残留：{:?}",
            s.leftover_tmp()
        );
    }

    /// 崩溃残留的 `*.tmp` 必须能被 `cleanup_stale_tmp()` 幂等清掉，且**不影响读方**。
    #[test]
    fn stale_tmp_is_ignored_by_readers_and_cleanable() {
        let d = tmpdir("stale");
        let s = StateStore::open(&d, 2).unwrap();
        s.commit(
            &parts(&d, &[("config.json", json!({"a": 1}))]),
            "w",
            1000,
            1,
        )
        .unwrap();
        // 手工制造"崩溃残留"
        fs::write(d.join("config.json.9999.tmp"), b"half-written").unwrap();
        fs::write(d.join("rules.json.9999.tmp"), b"half-written").unwrap();
        assert_eq!(s.load(), s.load());
        assert!(
            matches!(s.load(), LoadState::Committed(_)),
            "残留 tmp 不得影响读方"
        );
        assert_eq!(s.cleanup_stale_tmp(), 2);
        assert_eq!(s.cleanup_stale_tmp(), 0, "幂等");
    }

    /* ================================================================= */
    /* ·  / 08 / 09：`history/` 的**清理**必须完备       */
    /* ================================================================= */

    /// ：核验 `.meta.json` 必须与世代目录**同寿命**（从不裁剪
    /// ⇒ 生产实测 `history/` 里 86 个 meta vs **4**个世代目录 = 无界增长）。
    #[test]
    fn def222_07_audit_meta_is_pruned_with_history_keep() {
        let d = tmpdir("meta7");
        let s = StateStore::open(&d, 2).unwrap();
        // 6 次提交 ⇒ 5 个既有世代被快照过，但上限是 2 ⇒ 只应剩 2 个世代目录。
        for i in 1..=6u64 {
            let p = parts(&d, &[("config.json", json!({"v": i}))]);
            let c = s.commit(&p, "w", 1000 * i, i).unwrap();
            super::write_meta(&s, &c).expect("write meta");
        }
        assert_eq!(s.history_generations(), vec![4000, 5000], "世代目录留 2 个");
        // 显式再裁剪一次（模拟"上一次提交中途失败"后的补偿路径）。
        s.prune_history();
        let hdir = d.join("history");
        let mut metas: Vec<String> = fs::read_dir(&hdir)
            .unwrap()
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".meta.json").then_some(n)
            })
            .collect();
        metas.sort();
        // 保留集合 = 世代目录 {4000,5000} ∪ 当前代 {6000}；更早的（1000..3000）必须删掉。
        // 判据写成"**没有已无世代目录的孤儿 meta**"（会留 6 个，其中 5 个是孤儿）。
        let dirs: Vec<u64> = s.history_generations();
        let cur = s.current_revision().unwrap_or(0);
        for m in &metas {
            let rev: u64 = m.trim_end_matches(".meta.json").parse().expect("数字");
            assert!(
                dirs.contains(&rev) || rev == cur,
                "**孤儿 meta 必须被裁掉**{m}（保留世代 {dirs:?}，当前代 {cur}）"
            );
        }
        assert!(
            metas.len() <= dirs.len() + 1,
            "meta 数量必须与保留世代 + 当前代同阶（是 6 个）：{metas:?}"
        );
        // 保留世代里最老的那个（= 4000，**回退点**）的 meta 必须**在**。
        assert!(
            hdir.join("4000.meta.json").is_file(),
            "回退点世代的 meta 不得被误删：{metas:?}"
        );
        assert!(
            !hdir.join("3000.meta.json").exists(),
            "已被裁掉的世代的 meta 必须删掉：{metas:?}"
        );
    }

    /// ：残留 `*.tmp` 的清理必须覆盖**各 part 目录**（不只是 `state/`）。
    ///
    ///  只扫 `state/`，而暂存文件写在**每个 part 自己的目录**里
    /// （ENOSPC 复现留下 `/etc` 侧的 `config.json.<rev>.tmp` ⇒ 永远没人清）。
    #[test]
    fn def222_08_stale_tmp_cleanup_covers_every_part_directory() {
        let state = tmpdir("tmp8-state");
        let etc = tmpdir("tmp8-etc");
        fs::create_dir_all(&etc).unwrap();
        let cfg = etc.join("config.json");
        let mut p: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 1})));
        p.insert(state.join("rules.json"), StateStore::json_bytes(&json!([])));
        let s = StateStore::open(&state, 2).unwrap();
        s.commit(&p, "w", 1000, 1).unwrap();

        // 崩溃残留：**跨目录**两个（state/ 一个、/etc 形目录一个）。
        fs::write(state.join("rules.json.9999.tmp"), b"half").unwrap();
        fs::write(etc.join("config.json.9999.tmp"), b"half").unwrap();
        // 读方完全不受影响。
        assert!(matches!(s.load(), LoadState::Committed(_)));
        let found = s.leftover_tmp();
        assert_eq!(found.len(), 2, "必须同时发现两处残留：{found:?}");
        assert!(
            found.iter().any(|f| f.contains("config.json.9999.tmp")),
            "**part 目录里的 tmp 必须被发现**（漏掉这一处）：{found:?}"
        );
        assert_eq!(s.cleanup_stale_tmp(), 2, "两处都要清掉");
        assert_eq!(s.cleanup_stale_tmp(), 0, "幂等");
        assert!(!etc.join("config.json.9999.tmp").exists());
        let _ = fs::remove_dir_all(&etc);
    }

    /// ：`history/` 的裁剪**不能只看 commit 是否成功**——
    /// `startup_cleanup` 必须能补偿"上次提交中途失败"留下的超额世代。
    #[test]
    fn def222_09_startup_cleanup_compensates_a_failed_commit() {
        let d = tmpdir("prune9");
        let s = StateStore::open(&d, 2).unwrap();
        for i in 1..=2u64 {
            s.commit(
                &parts(&d, &[("config.json", json!({"v": i}))]),
                "w",
                1000 * i,
                i,
            )
            .unwrap();
        }
        // 手工模拟"第 1 步快照成功、第 3/4 步失败后进程退出"：
        // 多出**两个**世代目录 + 两个 meta（一个不够 —— 上限是 2）。
        for rev in [998u64, 999] {
            let extra = d.join("history").join(rev.to_string());
            fs::create_dir_all(extra.join("parts")).unwrap();
            fs::write(extra.join("commit.json"), b"{}").unwrap();
            fs::write(d.join("history").join(format!("{rev}.meta.json")), b"{}").unwrap();
        }
        let h1 = s.history_generations();
        assert!(
            h1.len() > 2,
            "构造必须真的超出上限（否则本用例没有覆盖补偿路径）：{h1:?}"
        );
        // 启动清理必须把它裁到上限，**且按"最老优先"裁**（保留最新世代 = 回退优先级最高）。
        let removed_tmp = startup_cleanup(&s);
        assert_eq!(removed_tmp, 0, "本例没有 tmp 残留");
        let hist = s.history_generations();
        assert_eq!(
            hist.len(),
            2,
            "启动补偿必须回到上限：{hist:?}（构造前 {h1:?}）"
        );
        assert_eq!(
            hist[0], h1[1],
            "必须裁掉**最老**的那个（998），保留紧随其后的：{hist:?} vs {h1:?}"
        );
        assert!(
            !d.join("history").join("998.meta.json").exists(),
            "被裁世代的 meta 也必须一起删（会留成孤儿）"
        );
        let metas: Vec<String> = fs::read_dir(d.join("history"))
            .unwrap()
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".meta.json").then_some(n)
            })
            .collect();
        assert!(metas.len() <= 2, "meta 也必须回到上限内：{metas:?}");
    }

    /// `commit.json` 记录了盘上**不存在**的 part ⇒
    /// **不得**判撕裂/回退（每次启动都会误报 `WARN 已回退到上一代`）。
    ///
    /// 复现场景（实测）：交付收尾**故意删除**了 `rules_local.json` 镜像，
    /// 而更早的世代 `commit.json` 里仍记着它 ⇒ 内容其实一条没丢，却被判"撕裂"。
    #[test]
    fn def222_11_a_missing_part_is_reported_but_does_not_force_a_rollback() {
        let d = tmpdir("missing11");
        let s = StateStore::open(&d, 2).unwrap();
        let cfg = d.join("config.json");
        let mirror = d.join("rules_local.json");
        // ① 第一代：**含**镜像（模拟的提交计划）。
        let mut p1: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        p1.insert(cfg.clone(), StateStore::json_bytes(&json!({"v": 1})));
        p1.insert(
            mirror.clone(),
            StateStore::json_bytes(&json!({"rules": []})),
        );
        s.commit(&p1, "w", 1000, 1).unwrap();
        // ② 第二代：**不含**镜像（模拟的计划）⇒ 镜像从此不再被刷新/重建。
        let mut p2: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        p2.insert(cfg.clone(), StateStore::json_bytes(&json!({"v": 2})));
        s.commit(&p2, "w", 2000, 2).unwrap();
        // ③ 运维/交付收尾删掉镜像（这是**正常**动作，不是损坏）。
        fs::remove_file(&mirror).unwrap();
        // ④ 手工把镜像写回**当前**世代的记录里（模拟"上一代的计划含它"这一事实）：
        // 直接改盘上的 commit.json，等价于"其他实现写的提交点 + 新版本读"。
        let mut c = s.read_commit().unwrap();
        c.parts.push(PartMeta {
            path: mirror.to_string_lossy().to_string(),
            path_hex: path_hex_encode(&mirror),
            sha256: sha256_hex(b"whatever"),
            bytes: 8,
        });
        c.parts.sort_by(|a, b| a.path.cmp(&b.path));
        s.replace_commit(&c).unwrap();

        // ⑤ 读方：**当前世代仍然可用**（不判撕裂、不回退）。
        match s.load() {
            LoadState::Committed(got) => assert_eq!(got.revision, c.revision),
            other => {
                panic!("缺一个 part **不得**判撕裂/回退（在这里每次启动都误报）：{other:?}")
            }
        }
        // ⑥ 但必须**如实回报**（不得静默）。
        let missing = s.missing_parts();
        assert_eq!(
            missing.len(),
            1,
            "缺失的 part 必须被报出来（否则镜像承诺会静默失效）：{missing:?}"
        );
        assert!(missing[0].ends_with("rules_local.json"), "{missing:?}");
        // ⑦ 反证：**内容**被改坏仍然必须回退（判据没有被放松成"永不回退"）。
        fs::write(&cfg, StateStore::json_bytes(&json!({"v": 999}))).unwrap();
        match s.load() {
            LoadState::RolledBack { broken, restored } => {
                assert_eq!(broken, c.revision);
                assert_eq!(restored.revision, 1000);
            }
            other => panic!("内容损坏必须回退，实际 {other:?}"),
        }
    }

    #[test]
    fn legacy_layout_without_commit_json_is_not_an_error() {
        let d = tmpdir("legacy");
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("config.json"),
            StateStore::json_bytes(&json!({"old": true})),
        )
        .unwrap();
        fs::write(
            d.join("rules_local.json"),
            StateStore::json_bytes(&json!([])),
        )
        .unwrap();
        let s = StateStore::open(&d, 2).unwrap();
        assert_eq!(s.load(), LoadState::Legacy, " 布局必须是 Legacy（待迁移）");
    }

    #[test]
    fn sha256_matches_known_vectors() {
        // NIST FIPS 180-4 示例
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// **-B回归**提交 `config.json` 必须**保留原有权限位**
    /// （安装口径 `0640`），不得因 `File::create(tmp)` 的默认 `0644` 而放宽；
    /// 目标文件不存在时也必须落 `0640`（不是 `0644`）。
    #[cfg(unix)]
    #[test]
    fn commit_preserves_config_json_mode_and_defaults_to_0640() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("mode");
        fs::create_dir_all(&d).unwrap();
        let s = StateStore::open(&d, 2).unwrap();
        let cfg = d.join("config.json");
        // ① 已存在 0640（= install.sh 装出来的形态）：提交两次都必须仍是 0640。
        fs::write(&cfg, b"{}").unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o640)).unwrap();
        let mut p = BTreeMap::new();
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 1})));
        s.commit(&p, "test", 1000, 10).unwrap();
        let m1 = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(m1, 0o640, "提交必须保留 0640");
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 2})));
        s.commit(&p, "test", 2000, 11).unwrap();
        assert_eq!(
            fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
            0o640,
            "第二次提交同样必须保持 0640"
        );
        // ② 目标不存在（新增 part）：默认 0640（安装口径），不是 0644。
        let fresh = d.join("fresh-part.json");
        let mut p2 = BTreeMap::new();
        p2.insert(fresh.clone(), StateStore::json_bytes(&json!({"b": 1})));
        s.commit(&p2, "test", 3000, 12).unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o640,
            "不存在的 part 必须落 0640（不是 File::create 的默认 0644）"
        );
    }

    /// 非 UTF-8 part 路径必须**无损**进 `commit.json`（`path_hex`）。
    ///
    ///  及更早只写 `path = to_string_lossy()` ⇒ 非 UTF-8 的 `config.json` 路径被写成
    /// U+FFFD，重启 `load()` 找不到该 part（“必需 part 缺失”/回退、撕裂检测失效）。
    /// 这里断言：① 非 UTF-8 路径带 `path_hex` 且 `pathbuf()` 还原原始字节；② UTF-8 路径
    /// **不写**sidecar（`commit.json` 对既有部署逐字节不变）；③ 重启后仍判 `Committed`。
    #[test]
    fn p3_02_non_utf8_part_path_roundtrip() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let d = tmpdir("nonutf8part");
        fs::create_dir_all(&d).unwrap();
        let raw_dir = d.join(std::ffi::OsString::from_vec(b"b\xff".to_vec()));
        fs::create_dir_all(&raw_dir).unwrap();
        let cfg = raw_dir.join("config.json");
        let plain = d.join("plain.json");
        let s = StateStore::open(&d, 2).unwrap();
        let mut p = BTreeMap::new();
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 1})));
        p.insert(plain.clone(), StateStore::json_bytes(&json!({"b": 2})));
        let c = s.commit(&p, "test", 1000, 10).unwrap();

        let cfg_meta = c
            .parts
            .iter()
            .find(|x| x.pathbuf() == cfg)
            .expect("cfg part");
        assert!(cfg_meta.path_hex.is_some(), "非 UTF-8 路径必须写 path_hex");
        assert_eq!(
            cfg_meta.pathbuf().as_os_str().as_bytes(),
            cfg.as_os_str().as_bytes(),
            "pathbuf 必须还原原始字节"
        );
        let plain_meta = c
            .parts
            .iter()
            .find(|x| x.pathbuf() == plain)
            .expect("plain part");
        assert!(
            plain_meta.path_hex.is_none(),
            "UTF-8 路径不得写 path_hex（commit.json 对既有部署逐字节不变）"
        );

        let raw = fs::read_to_string(d.join("commit.json")).unwrap();
        assert!(raw.contains("\"path_hex\""), "commit.json 必须记录无损字节");
        match s.load() {
            LoadState::Committed(c2) => assert_eq!(c2.revision, c.revision),
            other => panic!("非 UTF-8 part 路径重启后必须仍判 Committed，got {other:?}"),
        }
        // 既有副本也按原始字节命名（下一次提交会 snapshot 上一代）。
        let mut p2 = BTreeMap::new();
        p2.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 2})));
        p2.insert(plain.clone(), StateStore::json_bytes(&json!({"b": 3})));
        s.commit(&p2, "test", 2000, 11).unwrap();
        let hist = s.hist_part_path(c.revision, &cfg);
        assert!(hist.is_file(), "既有副本必须存在：{}", hist.display());
    }

    /// 非 UTF-8 **长**part 名（250 B）也必须能提交。
    ///
    /// 暂存名是 `<lossy-name>.<rev>.tmp`：`0xFF` 被展开成 3 B 的 U+FFFD ⇒ 暂存名
    /// > `NAME_MAX` ⇒ `File name too long` ⇒ 整个世代不提交（API 500、规则/订阅不落盘）。
    /// 现在暂存名是固定宽度 ASCII（rev + 路径字节哈希）。
    #[test]
    fn p2_04_long_non_utf8_part_name_stages_with_bounded_tmp() {
        use std::os::unix::ffi::OsStringExt;
        let d = tmpdir("longnonutf8part");
        fs::create_dir_all(&d).unwrap();
        let mut name = vec![b'x'; 244];
        name.push(0xff);
        name.extend_from_slice(b".json"); // 250 B；lossy 展开 252 B
        let cfg = d.join(std::ffi::OsString::from_vec(name));
        let s = StateStore::open(&d, 2).unwrap();
        let mut p = BTreeMap::new();
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 1})));
        let c = s
            .commit(&p, "test", 1000, 10)
            .expect("长非 UTF-8 part 名必须能提交（暂存名有界）");
        assert_eq!(c.parts.len(), 1);
        assert!(cfg.is_file(), "part 必须落盘");
        match s.load() {
            LoadState::Committed(c2) => assert_eq!(c2.revision, c.revision),
            other => panic!("重启后必须仍判 Committed，got {other:?}"),
        }
        // 暂存文件不得残留
        let leftovers: Vec<String> = fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "暂存文件残留：{leftovers:?}");
    }

    /// `Commit::part` 必须按**无损路径**查找（用有损 `path` 比较）。
    #[test]
    fn p3_01_commit_part_lookup_uses_lossless_path() {
        use std::os::unix::ffi::OsStringExt;
        let d = tmpdir("commitpartlookup");
        fs::create_dir_all(&d).unwrap();
        let raw_dir = d.join(std::ffi::OsString::from_vec(b"x\xff".to_vec()));
        fs::create_dir_all(&raw_dir).unwrap();
        let cfg = raw_dir.join("config.json");
        let s = StateStore::open(&d, 2).unwrap();
        let mut p = BTreeMap::new();
        p.insert(cfg.clone(), StateStore::json_bytes(&json!({"a": 1})));
        let c = s.commit(&p, "test", 1000, 10).unwrap();
        assert!(c.part(&cfg).is_some(), "非 UTF-8 路径必须能查到 part");
        assert!(c.part(Path::new("/definitely/not/here.json")).is_none());
    }

    /// 空 `path_hex` 视为无效 ⇒ 回退到 `path`（不能变成空路径）。
    #[test]
    fn p3_02_empty_path_hex_falls_back_to_path() {
        let m = PartMeta {
            path: "/etc/ebpdns/config.json".to_string(),
            path_hex: Some(String::new()),
            sha256: "0".repeat(64),
            bytes: 1,
        };
        assert_eq!(m.pathbuf(), PathBuf::from("/etc/ebpdns/config.json"));
        let odd = PartMeta {
            path: "/x/config.json".to_string(),
            path_hex: Some("abc".to_string()),
            sha256: "0".repeat(64),
            bytes: 1,
        };
        assert_eq!(odd.pathbuf(), PathBuf::from("/x/config.json"));
    }
}
