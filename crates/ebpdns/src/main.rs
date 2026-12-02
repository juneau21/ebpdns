//! **[历史归因]** ebpdns 命令行 / 守护进程装配：忠实对齐 Python `cli.py` 的启动顺序与优雅退出。
//!
//! # 启动顺序（对齐 cli.py run()）
//! 1. tracing 初始化（env-filter + fmt）；
//! 2. load_config（文件 or 默认）+ CLI 端口/host 覆盖；
//! 3. 构造 UpstreamRuntime + RealClock + ServerTelemetry + SharedCircuit + ProductionQuerier；
//! 4. Resolver::new；
//! 6. cache.restore（cache_persist gate + persist_ttl）；
//! 7. 起 DNS UDP/TCP 监听 + API server；
//! 8. spawn resolver 后台任务（预取/测速等）。
//!
//! # 优雅退出（SIGTERM/SIGINT 或 /api/restart）
//! 停 DNS/API → cache.serialize 落盘（cache_persist）→ resolver.shutdown → 退出；
//! /api/restart 路径以退出码 3 退出（systemd on-failure 自动拉起）。

// 2.1.8：`default_config()` 的 `json!({...})` 新增了 9 个 2.1.8 键后，`json_internal!`
// 的递归展开触及 256 上限（编译器明确建议提高该值）；仅影响宏展开深度，无运行时语义。
#![recursion_limit = "512"]

use std::net::{SocketAddr, ToSocketAddrs};
// **2.3.5（P3-01）/ 2.3.6（P2-01…P3-09）**：启动备份的**创建即窄权限**
// （`OpenOptionsExt::mode`）、fd 级 `fchmod`（`PermissionsExt`）、`nlink`/文件类型判定
// （`MetadataExt`）、目录 flock（`libc`）。本产品只交付 Linux。
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ebpdns_cache::DnsCache;

use clap::{Parser, ValueEnum};
use ebpdns_resolver::breaker::SharedCircuit;
use ebpdns_resolver::clock::RealClock;
use ebpdns_resolver::config::ResolverConfig;
use ebpdns_resolver::config::{CURRENT_CONFIG_VERSION, LEGACY_CONFIG_VERSION};
use ebpdns_resolver::production::ProductionQuerier;
use ebpdns_resolver::Resolver;
use ebpdns_rules::{rule_from_json, RuleSource};
use ebpdns_server::{AppState, DnsServer, ServerTelemetry, StateCtx, VERSION};
use parking_lot::RwLock;
use serde_json::{json, Value};

/// **2.1.22 阶段一**：`state/` 装配（路径解析 / 启动四态序列 / 离线迁移辅助）。
mod cache_persist;
mod main_state;
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// ebpdns 守护进程。
#[derive(Parser, Debug, Clone)]
#[command(name = "ebpdns", version, about = "ebpdns 本地递归 DNS")]
struct Args {
    /// 子命令（默认 run）。
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// 配置文件路径。
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// DNS UDP 端口（覆盖配置）。
    #[arg(long = "dns-udp-port")]
    dns_udp_port: Option<u16>,

    /// DNS TCP 端口（覆盖配置）。
    #[arg(long = "dns-tcp-port")]
    dns_tcp_port: Option<u16>,

    /// API 监听端口（覆盖配置）。
    #[arg(long = "api-port")]
    api_port: Option<u16>,

    /// API 监听地址（覆盖配置）。
    #[arg(long = "api-host")]
    api_host: Option<String>,

    /// 前台运行（不 daemonize；本实现始终前台，对齐容器/systemd 用法）。
    #[arg(long)]
    foreground: bool,

    /// 日志级别（trace/debug/info/warn/error）。
    #[arg(long)]
    log_level: Option<String>,

    /// 日志格式：plain / json。
    #[arg(long)]
    log_format: Option<LogFormat>,

    // ---- **2.1.23（DEF-222-02 / DEF-222-03）新增：路径逃逸与共享目录的显式开关** ----
    /// **2.1.23（DEF-222-02）**：`state/` 目录（覆盖配置里的 `state_dir`）。
    ///
    /// 存在意义：配置文件损坏时服务**拒绝启动**（fail-closed，见 `--allow-bad-config`）；
    /// 运维若确实想在这种情况下起来，必须用本参数**显式**给出状态目录 ——
    /// 这样"用默认生产路径"就永远不是**意外**结果。
    ///
    /// **2.1.24**：本参数是 **clap 全局参数**（`global = true`）—— 因此
    /// `ebpdns migrate-config --state-dir <目录>` / `ebpdns migrate-config --export-legacy
    /// --state-dir <目录>` 也能用。2.1.23 只在根参数位接受它，于是 `migrate-config`
    /// 的报错文案建议了一个**它自己用不了**的选项（`error: unexpected argument
    /// '--state-dir' found`，实测 rc=2）。
    #[arg(long = "state-dir", global = true)]
    state_dir: Option<PathBuf>,

    /// **2.1.23（DEF-222-02）**：允许在**配置文件解析失败**时用内置默认配置继续启动。
    ///
    /// 默认（不开本开关）是 **fail-closed**：配置文件存在但读不出/不是合法 JSON ⇒
    /// **拒绝启动**（退出码 2）并打印明确原因。理由（审计 DEF-222-02 实测）：
    /// 2.1.22 只打一条 WARN 就继续，于是 `state_dir` 取不到值 ⇒ 回落到
    /// `/var/lib/ebpdns/state` ⇒ **隔离实例会去读写生产的状态目录并执行回退逻辑**。
    /// 打开本开关时**强制要求** `--state-dir`（否则仍然拒绝启动），
    /// 从机制上排除"配置不可信却落到生产路径"。
    #[arg(long = "allow-bad-config")]
    allow_bad_config: bool,

    /// **2.1.23（DEF-222-03）**：允许**多实例共用同一个 `state_dir`**（危险）。
    ///
    /// 默认行为：启动时对 `<state_dir>/.lock` 取**独占 `flock`**；已被别的进程持有
    /// ⇒ **拒绝启动**。共存实例会直接互相覆盖 `config.json` 与提交点（审计实测：
    /// B 实例一次 `PUT /api/config` 就改掉了 A 实例的配置），因此默认拒绝。
    /// 只有"确实要共用一个状态目录"的场景才开它，且会在启动日志留下 WARN。
    ///
    /// **2.1.24**：与 `--state-dir` 一样改为 **clap 全局参数** —— 离线迁移
    /// （`migrate-config` / `--export-legacy`）在服务运行中重锚提交点时**必须**能显式
    /// 表达"我知道服务在跑，仍要重锚"，否则它给出的唯一出路是"停服"。
    #[arg(long = "allow-shared-state-dir", global = true)]
    allow_shared_state_dir: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum LogFormat {
    Plain,
    Json,
}

#[derive(Parser, Debug, Clone)]
enum Cmd {
    /// 启动守护进程（默认）。
    Run,
    /// **2.1.16（修复项 6）**：离线校验配置（不启动服务）。
    ///
    /// 语义：读 `--config`（缺省 `/etc/ebpdns/config.json`）→ `migrate_cfg` 迁移到
    /// 当前 schema 版本 → 全键类型/范围/枚举校验 + 未知键告警。
    /// **退出码**：0 = 无错误（告警不致命）；2 = 有错误（配置不可用）。
    /// 用法：`ebpdns check-config --config /etc/ebpdns/config.json`
    ///
    /// 注意：`--config` 在**子命令上**也有一份（`config`）——clap 的根参数必须在子命令
    /// **之前**给（`ebpdns --config X check-config`），而运维直觉是写在后面，因此这里
    /// 显式再声明一次，两种写法都支持（子命令上的值优先）。
    #[command(name = "check-config", alias = "check")]
    CheckConfig {
        /// 配置文件路径（缺省 `/etc/ebpdns/config.json`）。
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// **2.3.0（P3-04）**：跳过主机名 DNS 预检（只做字面量/IP/旧 host:port 判定）。
        ///
        /// 用于 DNS 临时故障或离线审计：避免 1.5s 预算带来的耗时抖动与随网络变化的
        /// WARN；返回码语义不变（0 = 无错误，2 = 有错误）。
        #[arg(long)]
        offline: bool,
    },
    /// **2.1.18（修复项 1②）**：**只做加法**的配置迁移（补齐缺失键，写前备份）。
    ///
    /// 语义：读 `--config`（缺省 `/etc/ebpdns/config.json`）→ 解析 JSON →
    /// 补 `default_config()` 里有而文件里缺的**顶层键**（**绝不**改动/删除用户已给出的
    /// 值）→ 执行 schema 迁移（`config_version` 与 1→2 的新增键）→
    /// 备份到 `config.json.bak.<ts>` → 原子写回 → 打印**逐键差异**（补了哪些）。
    ///
    /// 为什么必须由二进制提供（而不是 install.sh 里用 python/jq 拼）：
    /// "2.1.19 的新键集合"就是 `main.rs::default_config()` 这个**函数**——
    /// 任何外部实现都是它的副本，必然随版本漂移。安装脚本调用本子命令即可，
    /// 不必（也不能）自己维护一份键表。
    ///
    /// **退出码**（**2.1.24 定版**，与旧码兼容 —— 旧码只多不少）：
    /// * `0` = 完成（含"无缺失键"的 no-op 与 `--dry-run`）；
    /// * `1` = 文件系统/备份/写回失败；
    /// * `2` = 配置不是合法 JSON 对象 / 迁移后仍有错误（**不改动**文件）；
    /// * `3` = **未落盘**（新增）：既没有 `--state-dir`、配置里也没有 `state_dir`
    ///   ⇒ 只做**只读报告**，**一个字节都不写**（也**绝不**回落到生产路径
    ///   `/var/lib/ebpdns/state` —— 2.1.23 正是在这里把生产状态目录写坏了）；
    /// * `4` = **配置已写回、但提交点未更新**（新增）：重锚 `state/` 失败（最常见原因：
    ///   服务正在运行、持有 `<state_dir>/.lock` 的独占 flock）。这不是"迁移失败"
    ///   —— 配置文件**已经**是迁移后的内容，缺的只是提交点的重锚。
    ///
    /// `--dry-run` 只打印差异不写文件（退出码语义相同）。
    ///
    /// **`--state-dir` / `--allow-shared-state-dir`（2.1.24）**：本子命令现在也接受
    /// 这两个参数（父级 `Args` 上标了 `global = true`）。2.1.23 的缺陷是
    /// `migrate-config` **没有任何指定状态目录的手段**（`--state-dir` 报
    /// `unexpected argument`，rc=2），于是离线迁移只能落到配置里的值或生产默认值。
    #[command(name = "migrate-config", alias = "migrate")]
    MigrateConfig {
        /// 配置文件路径（缺省 `/etc/ebpdns/config.json`）。
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// 只打印将要补的键与备份路径，**不写**任何文件。
        #[arg(long)]
        dry_run: bool,
        /// **只做校验**（等价于 `check-config`），不迁移、不写回。
        ///
        /// 供 install.sh 在"安装后、enable 之前"用**已安装的二进制**复核目标配置
        /// （此时包内二进制可能因跨平台解包丢执行位而不可用，见 install.sh 文档）。
        #[arg(long)]
        check_only: bool,
        /// **2.1.22 阶段一（3 → 2 回退）**：把 `state/rules.json`（规则唯一真源）
        /// **逐字节**导出回 `config.json` 的 `rules` 键，并把 `config_version`
        /// 降回 2 ⇒ 旧二进制（2.1.16 … 2.1.21）能直接读这份配置。
        ///
        /// 语义：**先备份** `config.json.bak.<ts>` → 原子替换。
        /// 真源不存在/不可解析 ⇒ **不改动任何文件**，退出码 2。
        #[arg(long = "export-legacy")]
        export_legacy: bool,
    },
}

/// **2.1.47 / M-247**：glibc 分配器调参 —— 把每线程 arena 上界压到 2 个。
///
/// 背景：8 核机器上 glibc 默认可为每个竞争线程创建独立 arena（上限 8 x cores）。
/// 实测 2.1.46 长跑 `VmData` 涨到 1.5~1.9 GB（24~30 个 64/128 MB arena），
/// 每次全量规则重建（瞬时十几 MB）都会把新 arena 的页"烧"进 RSS 且 `malloc_trim`
/// 无法跨碎片回收 —— 24h soak 的 RSS 单调上行与此吻合。
///
/// 只影响**分配器策略**，不改变任何协议/规则/缓存语义；非 glibc 平台为 no-op。
fn tune_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        extern "C" {
            fn mallopt(param: i32, value: i32) -> i32;
        }
        // glibc malloc.h：M_ARENA_MAX = -8（arena 数量硬上限）、
        // M_MMAP_THRESHOLD = -3（超过阈值走 mmap，free 即归还内核）。
        const M_ARENA_MAX: i32 = -8;
        const M_MMAP_THRESHOLD: i32 = -3;
        // **2.1.48 / AUD-07**：arena 上界可配置（默认 2），便于高并发下做 2/4 的 A/B。
        let arena_max = std::env::var("EBPDNS_MALLOC_ARENA_MAX")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .filter(|v| *v >= 1)
            .unwrap_or(2);
        // 失败不致命（老 glibc / 受限 seccomp 下保持默认策略）；返回值记日志供排查。
        let rc_arena = mallopt(M_ARENA_MAX, arena_max);
        // **M-248**：1 MiB 以上分配恒走 mmap —— 订阅响应体（2~4 MB）free 时直接归还
        // 内核，不再有“动态 mmap 阈值上调后被 heap 留住、RSS 逐次台阶上行”的机制。
        let rc_mmap = mallopt(M_MMAP_THRESHOLD, 1024 * 1024);
        tracing::info!(
            arena_max,
            rc_arena,
            rc_mmap,
            "glibc 分配器调参（mallopt M_ARENA_MAX / M_MMAP_THRESHOLD）"
        );
    }
}

/// **2.1.48 / AUD-07**：`tune_allocator()` 必须在 tokio runtime（及其 worker 线程）
/// 创建**之前**执行 —— `#[tokio::main]` 会先 build runtime 再 `block_on` async body，
/// 旧写法“async 体第一条语句”其实晚于 worker 创建，`M_ARENA_MAX` 约束力无法保证。
fn main() {
    tune_allocator();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("构建 tokio runtime 失败");
    rt.block_on(async_main());
}

async fn async_main() {
    let args = Args::parse();

    // **2.1.16（修复项 6）**：`check-config` 子命令 —— 离线校验，不启动任何监听。
    // 必须在 tracing/配置加载之外**先**处理：它只读文件、只做校验、按退出码汇报。
    // `--config` 允许写在子命令上（运维直觉）或根上（clap 传统位置），子命令优先。
    if let Some(Cmd::CheckConfig { config, offline }) = args.cmd.as_ref() {
        let path = config.clone().or_else(|| args.config.clone());
        std::process::exit(run_check_config(path.as_deref(), *offline));
    }
    // **2.1.18（修复项 1②）**：`migrate-config` 子命令 —— 只做加法的补齐 + 备份。
    // 同样在任何监听/日志初始化之前处理（它只读写文件 + 按退出码汇报）。
    if let Some(Cmd::MigrateConfig {
        config,
        dry_run,
        check_only,
        export_legacy,
    }) = args.cmd.as_ref()
    {
        let path = config.clone().or_else(|| args.config.clone());
        // **2.1.24**：把 `--state-dir` 与环境变量显式传下去 —— 离线迁移**绝不**自己
        // 去解析"默认运营路径"（见 `migrate_state_dir` 的文档）。
        let env_state_dir = std::env::var("EBPDNS_STATE_DIR").ok();
        std::process::exit(run_migrate_config(
            path.as_deref(),
            *dry_run,
            *check_only,
            *export_legacy,
            args.allow_shared_state_dir,
            args.state_dir.as_deref(),
            env_state_dir.as_deref(),
        ));
    }
    let _ = args.cmd; // 默认 run

    // 1) tracing 初始化。
    //
    // **2.1.19（F-08 修复：`log_level` / `log_format` 配置键完全不生效）**：
    // 此前只把 **CLI 参数**传进来，而 `init_tracing` 里 `EnvFilter::try_from_default_env()`
    // 让 `RUST_LOG` **无条件覆盖**配置 —— 实测：写 `log_level=debug` 重启后 **0 行 DEBUG**，
    // 而加 `RUST_LOG=debug` 立刻有 ⇒ 配置键是**死键**（文档承诺与运行态不符）。
    //
    // 现在的优先级（**写进 README**）：`--log-level`（CLI） > `RUST_LOG`（环境）
    // > 配置文件 `log_level` > 内置默认 `info`；`log_format` 同理：
    // `--log-format` > 配置 `log_format` > 内置默认 `plain`。
    //
    // 实现注意：必须**在加载完整配置之前**读一次文件（日志初始化要尽早，否则启动期
    // 日志会落在默认级别），因此这里只做"peek"：读文件、取这两个键、**不做任何校验**
    // 也不改动 `cfg`。真正的配置加载仍在下面，语义与顺序不受影响。
    let (cfg_log_level, cfg_log_format) = peek_log_config(args.config.as_deref());
    // **2.1.20（A-01 修复：F-08 的反向回归）**：2.1.19 写成
    // `args.log_level.or(cfg_log_level)` 并把 `Some(l)` 直接 `EnvFilter::new(l)`，
    // 于是**只要配置文件里有 `log_level`（出厂模板恒有 `"info"`）`RUST_LOG` 就完全失效**
    // —— 实测 A/B 两组 `RUST_LOG=debug` 都是 0 行 DEBUG，删掉该键才有 1 行。
    // 真正的优先级（注释与 README 都这么写）是：
    //   `--log-level`（CLI） > `RUST_LOG`（环境） > 配置文件 `log_level` > 内置默认 `info`
    // 现在把"选哪个来源"抽成**纯函数** `pick_log_level`（可单测），并把环境变量显式读进
    // 来参与优先级（不再靠 `try_from_default_env` 的隐式行为）。
    let env_log_level = std::env::var("RUST_LOG").ok();
    let (level_src, level_val) = pick_log_level(
        args.log_level.as_deref(),
        env_log_level.as_deref(),
        cfg_log_level.as_deref(),
    );
    init_tracing(&level_val, level_src, args.log_format.or(cfg_log_format));

    // 2) 加载配置 + CLI 覆盖。
    //
    // **2.1.23（DEF-222-02，P0）**：配置文件**存在但读不出来/不是合法 JSON** ⇒
    // **默认 fail-closed（拒绝启动）**，而不是 2.1.22 的"WARN + 内置默认"。
    // 理由（审计实测）：默认配置里取不到 `state_dir` ⇒ 回落到生产路径
    // `/var/lib/ebpdns/state` ⇒ 隔离实例会去读写**别人的**状态目录并执行回退逻辑。
    // 要在这类情况下启动，必须同时给 `--allow-bad-config` **与** `--state-dir`
    //（见下），让"用哪个状态目录"永远是**显式**决定。
    let loaded = load_config(args.config.as_deref());
    let cfg_origin = loaded.origin;
    let mut cfg = loaded.cfg;
    if cfg_origin == ConfigOrigin::FileBroken {
        if !args.allow_bad_config {
            eprintln!(
                "ERROR: 配置文件无法使用（解析失败 / 不存在 / 不可读）：{}\n\
                 （**拒绝启动**：不允许在'配置不可信'时用内置默认继续跑 —— 那会把 \
                 `state_dir` 静默变成生产路径 `/var/lib/ebpdns/state`。）\n\
                 修法：① 修好该 JSON 后重启；或 ② 显式接受风险：\
                 `--allow-bad-config --state-dir <专用状态目录>`。",
                args.config
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<默认路径>".to_string())
            );
            std::process::exit(2);
        }
        if args.state_dir.is_none() {
            eprintln!(
                "ERROR: `--allow-bad-config` 必须与 `--state-dir <目录>` 一起使用。\n\
                 理由：配置不可信时**不允许**用默认生产状态目录 `/var/lib/ebpdns/state`\
                 （那会让隔离实例读写生产状态）。请显式给出状态目录。"
            );
            std::process::exit(2);
        }
        tracing::warn!(
            state_dir = %args.state_dir.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "**按 `--allow-bad-config` 用内置默认配置继续启动**（配置文件不可用）；\
             状态目录由 `--state-dir` 显式指定。配置文件修好后请去掉这两个开关。"
        );
    }
    // **2.3.4（P3-01）**：显式 CLI 覆盖同样是"本次启动对内存配置的改写"，state 首次提交会把它
    // 写进 config.json ⇒ 必须纳入 `changed` 并参与写前备份（2.3.3 之前它发生在备份之前、
    // 且不计入 changed，等于"覆盖会落盘但无备份"）。返回**真正改变了取值**的步骤。
    let cli_steps = apply_cli_overrides(&mut cfg, &args);
    // **2.3.2（P3-01）/ 2.3.3（P3-03）**：启动迁移/归一一旦发生，state 的首次提交会把结果
    // 持久化到 config.json（2.3.1 的"不写盘"文案与实测不符）。因此在任何 state 提交之前
    // 先做写前备份；2.3.3 起备份判据是 `changed`（与 `config_version` 解耦），
    // 文件名 `config.json.bak.v{from|v4}-<ts>`。
    // 备份路径必须与"实际加载的配置文件"一致：未显式 `--config` 时默认
    // `/etc/ebpdns/config.json` 同样要备份（不能因为 `args.config=None` 就跳过）。
    let startup_cfg_path = resolve_cfg_path(args.config.as_deref());
    // 2b) 配置迁移/补键：把 default_config() 作为底座合并进来，保证
    //     v1.9.162 契约里的全部顶层键都存在（老配置文件缺 circuit_fails /
    //     rule_local_file 等键时不再"看不见"），并注入规则/订阅独立文件路径。
    //     **2.3.4（P3-01）**：越界整数夹取也移入 `migrate_cfg`（见该函数），
    //     保证"先备份、后改写"对夹取同样成立。
    let mut startup_migration = migrate_cfg(&mut cfg, args.config.as_deref());
    merge_cli_overrides(&mut startup_migration, cli_steps);
    harden_startup_backup_permissions_or_warn(Some(&startup_cfg_path));
    backup_config_before_startup_migration(Some(&startup_cfg_path), &startup_migration);
    // **2.1.29 通用规则**：历史版本移除的键（含内核态缓存）与拼写错误的键一样，都是
    // **未知顶层键** —— 启动时只 WARN 并忽略，不逐一点名、不改写配置文件。
    for k in unknown_top_level_keys(&cfg) {
        tracing::warn!(
            key = %k,
            "配置含未知顶层键（将被忽略；历史版本移除的键无需手工删除）"
        );
    }
    // **2.1.20（A-03 修复：启动接受 / 写路径拒绝 ⇒ 之后任何保存都失败）**：
    // 启动期对**同一份** `validate_write` 判据做一次校验，越界值**夹取到合法区间**并打
    // **WARN**（含原值/新值/区间），使"启动成功 ⇒ 之后每次 `PUT /api/config` 都能正常保存"。
    //
    // 为什么选"夹取 + WARN"而不是"拒绝启动"：
    //   * 拒绝启动会让一台**原本能正常服务**的机器因为一个越界键彻底下线（可用性优先）；
    //   * `apply_cfg` 本来就在读的时候夹取/忽略（静默）—— 那正是"启动接受、写路径拒绝"
    //     的根源；现在把**同一件事**显式化：夹取结果进内存（`/api/config` 立即回显新值），
    //     并给出可归因的 WARN。
    //
    // **2.3.4（P3-01）**：夹取**不再是** `migrate_cfg` 之外的"无备份改写" —— 它已移入
    // `migrate_cfg`，先按 `changed` 备份原文件，再由 state 首次提交把夹取结果写回磁盘；
    // 日志文案已同步（不再声称"磁盘文件保持原样"）。这里不再单独调用。

    // ---- **2.1.22 阶段一：`state/` 启动序列**（**2.1.23 加固**）----
    //
    // 位置：在 `migrate_cfg`（含默认键补齐 / schema 迁移 / v4 归一 / 越界夹取）**之后**
    // （`state_dir` 与 `state_persist` 这两个新键到这一步一定已补齐）、在 AppState
    // 构造**之前**。
    //
    // 序列（顺序不可换）：
    //   resolve_state_dir_checked → StateStore::open(dir, 2) → acquire_state_lock()
    //     → cleanup_stale_tmp() → load() → 四态分派
    //
    // **2.1.23 的三处加固**（审计 DEF-222-02 / DEF-222-03 / DEF-222-04）：
    // ① `state_dir` 解析带 `origin`：**配置不可信时禁止**落到默认生产路径（fail-closed）；
    // ② 取 `state/` **独占 flock** + 校验提交点的 part 是否含自己的 `cfg_path`
    //    （默认拒绝共用 `state_dir` 的第二个实例）；
    // ③ `load()` 的四态**存进 `StateCtx`**，由 `/api/status.state_persist` 如实下发
    //    （2.1.22 只写日志 ⇒ 端点无法区分健康/已回退/Torn）。
    let sd_origin = if args.state_dir.is_some() {
        main_state::StateDirOrigin::Explicit
    } else {
        match cfg_origin {
            ConfigOrigin::FileOk => main_state::StateDirOrigin::Explicit,
            ConfigOrigin::NoFileFresh => main_state::StateDirOrigin::FreshInstall,
            // 配置不可信 ⇒ 只有"显式 --state-dir"才允许（上面已 exit，这里兜底）。
            ConfigOrigin::FileBroken => main_state::StateDirOrigin::ConfigUnusable,
        }
    };
    let state_dir =
        match main_state::resolve_state_dir_checked(&cfg, args.state_dir.as_deref(), sd_origin) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: 无法确定 `state/` 目录：{e}");
                std::process::exit(2);
            }
        };
    let state_on = main_state::enabled_by_cfg(&cfg);
    let mut state_ctx = StateCtx::disabled();
    if state_on {
        // ---- ① 独占锁（DEF-222-03）：默认拒绝第二个实例 ----
        let mut lock_note: Option<String> = None;
        let mut lock_ok = true;
        match main_state::acquire_state_lock(&state_dir) {
            Ok(l) => {
                tracing::info!(
                    state_dir = %state_dir.display(),
                    lock = %l.path().display(),
                    "已取得 `state/` 独占锁（单机单实例保护）"
                );
                // 句柄必须活到进程结束 ⇒ 交给静态守卫（drop 即释放 flock）。
                main_state::keep_lock_alive(l);
            }
            Err(e) => {
                if args.allow_shared_state_dir {
                    tracing::warn!(
                        state_dir = %state_dir.display(),
                        error = %e,
                        "**按 `--allow-shared-state-dir` 放行共用 `state_dir`**（危险）：\
                         两个实例会互相覆盖 `config.json` 与提交点，回退点可能指向别的实例"
                    );
                    lock_note = Some(e.to_string());
                } else {
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                }
            }
        }
        if let Some((store, ls)) = main_state::open_state(&state_dir) {
            // ---- ② 归属校验（DEF-222-03 第二道）：提交点里必须有本实例的 cfg_path ----
            if let Err(e) = main_state::commit_matches_own_cfg_path(&store, args.config.as_deref())
            {
                if args.allow_shared_state_dir {
                    tracing::warn!(state_dir = %state_dir.display(), "{e}");
                    lock_note = Some(e);
                } else {
                    tracing::error!(state_dir = %state_dir.display(), "{e}");
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                }
            }
            // ---- ③ 四态进 StateCtx（DEF-222-04）----
            let info = ebpdns_server::state::LoadStateInfo::from_load_state(&ls, true);
            // >>> 242B BEGIN P1-10-main >>> //
            // **2.1.42-B（P1-10）**：`RolledBack` 时 `load()` 已把 live parts
            // 从 history 恢复（并复验）。但 `cfg` 是在 state 序列**之前**从
            // （当时还撕裂的）live `config.json` 读的 ⇒ 必须按恢复后的文件重读，
            // 否则内存里仍是混合世代。这里重跑与启动相同的归一化，逐位一致。
            if matches!(ls, ebpdns_server::LoadState::RolledBack { .. }) {
                let reloaded = load_config(args.config.as_deref());
                if reloaded.origin == ConfigOrigin::FileOk {
                    cfg = reloaded.cfg;
                    let recovered_cli_steps = apply_cli_overrides(&mut cfg, &args);
                    // **2.3.2（P3-01）/ 2.3.3（P3-03）**：回退后重读的配置同样可能在本次
                    // 启动被归一/迁移，备份必须先于后续任何 state 提交；判据 `changed`
                    // 与版本解耦（同一份内容已备份则跳过，避免一次启动刷两份）。
                    // **2.3.4（P3-01）**：夹取已并入 `migrate_cfg`；CLI 覆盖同样并入 changed。
                    let mut recovered_migration = migrate_cfg(&mut cfg, args.config.as_deref());
                    merge_cli_overrides(&mut recovered_migration, recovered_cli_steps);
                    harden_startup_backup_permissions_or_warn(Some(&startup_cfg_path));
                    backup_config_before_startup_migration(
                        Some(&startup_cfg_path),
                        &recovered_migration,
                    );
                    tracing::warn!(
                        "state 已回退并恢复 live parts ⇒ 内存配置已按恢复后的 config.json 重新读取"
                    );
                }
            }
            // <<< 242B END P1-10-main <<< //
            if matches!(ls, ebpdns_server::LoadState::Legacy) {
                match main_state::migrate_legacy_rules(&mut cfg, args.config.as_deref(), &state_dir)
                {
                    Ok(steps) => {
                        for s in &steps {
                            tracing::info!("state/ 迁移: {s}");
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            state_dir = %state_dir.display(),
                            error = %e,
                            "**state/ 旧布局迁移失败**：本次不删除 `config.json.rules`（规则不会丢），\
                             服务按旧行为继续；修好权限后重启或跑 `ebpdns migrate-config`"
                        );
                    }
                }
            }
            state_ctx = StateCtx::with_store(store, state_dir.clone())
                .with_load_state(info)
                .with_lock(lock_ok && lock_note.is_none(), lock_note);
        }
        let _ = &mut lock_ok;
    } else {
        tracing::warn!("配置 `state_persist=false` ⇒ **统一持久化事务已按配置关闭**（退回 2.1.21 的各写者原子写）");
    }
    if state_ctx.is_on() {
        tracing::info!(
            state_dir = %state_dir.display(),
            "统一持久化事务已启用（config / rules / subscriptions 同一提交点）"
        );
    }

    let api_host = cfg
        .get("api")
        .and_then(|a| a.get("host"))
        .and_then(Value::as_str)
        .unwrap_or("127.0.0.1")
        .to_string();
    let api_port = cfg
        .get("api")
        .and_then(|a| a.get("port"))
        .and_then(Value::as_u64)
        .unwrap_or(8353) as u16;
    // 端口不在这里求值：DNS 端口由 `listen.udp/tcp/*6` 内嵌端口 / CLI / `dns_port` 三者
    // 在下面「起 DNS 监听」处统一决议（旧代码在这里算过一次却从没被读过 → 死代码警告）。
    let cache_persist = cfg
        .get("cache_persist")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    // **2.1.18（修复项 13）**：默认值统一为 **0**（与随包模板
    // `packaging/etc/ebpdns/config.json` 及 `default_config()` 一致）。
    //
    // `persist_ttl` 的**确切语义**（此前 README 写"默认 604800"、模板却是 0，
    // 用户看到"重启后缓存很快失效"就以为缓存没恢复）：
    //   - `> 0`：恢复时给条目一个**额外**的持久化窗口上限（秒），即
    //     `min(条目剩余 TTL, persist_ttl)` 之内仍视为有效；
    //   - `= 0`：**只按条目自身的剩余 TTL 承接**（短 TTL 域名重启后很快过期 ——
    //     这是设计行为，不是"缓存丢了"）。
    let persist_ttl = cfg
        .get("persist_ttl")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let cache_file = cfg
        .get("cache_file")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./ebpdns-cache.json"));
    // **2.1.18（修复项 10）**：**定期落盘间隔**（秒）。
    //
    // 背景（用户实测）：控制台文案此前写"每 60s + 退出保存"，但实现里**只有优雅退出**
    // 那一次写盘 —— 于是"kill -9 / 崩溃"必然丢缓存，且"每 60s"是**没有实现**的承诺。
    // 现在两个都成立：本值（默认 60，`0` = 关闭周期落盘）驱动一个后台任务，
    // 优雅退出那一次仍然保留（见下面「10) 优雅退出」）。
    let cache_save_interval = cfg
        .get("cache_save_interval")
        .and_then(Value::as_u64)
        .unwrap_or(60);

    // ---- **2.2.0（能力 1/3/5）：启动期硬拒绝（与 `check-config` rc=2 同口径）----
    //
    // 三类问题**不允许**带着启动：
    //  ① `cache_policy` 非 `s3fifo`（唯一策略；静默换引擎会改变容量/命中率语义）；
    //  ② 上游含已移除协议 `dot`/`doq`（逐条点名下标 + id；绝不静默降级成 udp/删条目）；
    //  ③ TLS 策略非法（`tls_min_version` 取值 / `tls_ca_file` 不可读或不含证书 /
    //     `tls_use_system_roots=false` 却没有任何自定义根）。
    // 放在这里（而不是紧跟 `clamp_out_of_range_config`）：上面还有一条"state 回退后
    // 重读 config.json"的路径会**再归一化一次**配置，两处都要被覆盖。
    // 输出格式与 `check-config` 保持一致，运维看到的是同一句话。
    let hard = startup_hard_rejections(&cfg);
    if !hard.is_empty() {
        for e in &hard {
            eprintln!("ERROR: {e}");
        }
        eprintln!(
            "拒绝启动：{} 条配置问题（本版本不会自动修改你的配置文件；修好后重启）",
            hard.len()
        );
        std::process::exit(2);
    }
    // **2.2.2（P2-04）**：旧配置上游兼容 —— 缺 `id/proto/host` 的历史条目在启动时跳过
    // 并 WARN（`check-config` 仍按原判据报 ERROR，可据此修复）；其余错误保持 fail-closed。
    for w in legacy_upstream_compat(&mut cfg) {
        tracing::warn!("{w}");
    }
    // **2.2.1（P2-05）**：启动路径与 `check-config` **同源**校验（`validate_schema` =
    // 文档级规则 + `validate_write`）。2.2.0 的缺陷：`listen` 写成字符串时服务照常启动
    // 并按默认地址绑定，而 `ebpdns check-config` 明确报 ERROR —— 同一份配置两套结论。
    // 现在非法即 fail-closed（exit 2），与 check-config 的 rc=2 完全一致。
    {
        let (schema_warn, schema_err) = validate_schema(&cfg);
        for w in &schema_warn {
            tracing::warn!("配置校验（与 check-config 同源）：{w}");
        }
        if !schema_err.is_empty() {
            for e in &schema_err {
                eprintln!("ERROR: {e}");
            }
            eprintln!(
                "拒绝启动：{} 条配置校验错误（与 `ebpdns check-config` 判据同源；\
                 修好后重启，本版本不会自动修改你的配置文件）",
                schema_err.len()
            );
            std::process::exit(2);
        }
    }

    // **2.3.1（P2-01）**：启动顺序**不可调换** —— 必须先把 `nat64_prefixes` 下发到
    // 连接层判据（`ebpdns_upstream::is_non_global_ip` 依赖进程级 NAT64 表），**再**做
    // 兼容扫描/建 overlay。2.3.0 的顺序相反：自定义前缀内的私网内嵌字面量（例如
    // `2a00:64::a00:1` → 10.0.0.1）在扫描时仍被当成公网 ⇒ 不进入 overlay、也不告警；
    // 前缀随后生效，连接层却拒绝该上游 ⇒ 查询静默 SERVFAIL。`check-config` 一直是
    // "先下发前缀再扫描"，本轮把启动路径对齐到同一顺序（同源校验）。
    //
    // 失败必须 fail-closed：非法前缀已由 `validate_schema` 报错，这里兜底 exit 2。
    if let Err(e) = apply_nat64_prefixes(&cfg) {
        eprintln!("ERROR: {e}");
        std::process::exit(2);
    }
    // **2.3.0（P2-01/P3-01/P3-05）/ 2.3.1（P3-01/P3-05）**：启动时扫描一次（DNS 在
    // 启动期、**无锁**），只有「缺键 + 私网字面量 / 解析到私网的主机名」进入内存
    // overlay；`cfg` 本身逐字节不变（订阅刷新 / PUT 写盘都不可能把它传播成 true）。
    let compat_hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(2_000), true);
    log_compat_hits(&compat_hits);
    let compat_overlay = build_compat_overlay(&compat_hits);
    // **2.3.0（P3-02）**：下发受信反代（`api` 段启动期固定；非法项已被 schema 校验拒绝）。
    ebpdns_server::api::set_trusted_proxies(ebpdns_server::state::trusted_proxies_of(&cfg));

    // 3-4) 构造 resolver 生产装配。
    let mut resolver_cfg = cfg_to_resolver(&cfg);
    let _compat_applied = compat_overlay.apply(&mut resolver_cfg, &cfg);
    // F03：订阅拉取/规则重建的**唯一权威**是 `subscribe::spawn_updater`
    // （它按「本地规则 + 订阅展开」合并重建）。resolver 内置的 bg_loop 会用
    // 「仅订阅 + 硬编码 block」覆盖整个规则索引，使本地规则静默失效，故这里
    // 清空 ResolverConfig.subscriptions 让内置订阅路径空转。
    resolver_cfg.subscriptions.clear();
    let tel = Arc::new(ServerTelemetry::new());
    // 后台采样任务：每 1.5s 采 hit_rate/qps/lat 写入 history ring（前端 5 图折线）。
    tel.clone().spawn_sampler();
    let clock = Arc::new(RealClock::default());
    let cb = SharedCircuit::new();
    let runtime = Arc::new(ebpdns_upstream::UpstreamRuntime::new());
    // **2.1.15（P1 高并发 P50/P99 线性恶化）**：单上游在途请求上限。
    // 与 `ResolverConfig::upstream_max_inflight` 同源（`apply_config` 已按配置写入），
    // 这里下发到 runtime 的闸门；`0` = 关闭（退回 2.1.14 行为）。
    runtime.set_max_inflight(resolver_cfg.upstream_max_inflight);
    // **2.2.0（能力 5）**：把顶层 TLS 策略下发到出站运行时（DoH/DoH3 共用）。
    // fail-closed：策略非法 ⇒ 拒绝启动（exit 2），不退回"默认系统根 + 1.2"。
    match build_tls_policy(&resolver_cfg) {
        Ok(p) => runtime.set_tls_policy(p),
        Err(e) => {
            eprintln!(
                "ERROR: {e}\n（TLS 策略非法 ⇒ 拒绝启动；修好 `tls_min_version` / \
                 `tls_ca_file` / `tls_use_system_roots` 后重启）"
            );
            std::process::exit(2);
        }
    }
    // 保留一份句柄注入 resolver：否则 per-upstream 健康统计与健康检查循环
    // 拿不到 runtime（`Resolver::new` 不会自动持有它）。
    let runtime_for_resolver = runtime.clone();
    let runtime_for_hook = runtime_for_resolver.clone();
    // 2.1.8 优化项 3/4：数据面调参句柄（自适应并发/对冲/按上游超时）必须与 Resolver
    // **同一份**，否则控制台改 timeout_ms/adaptive_* 只改 resolver cfg，
    // 已经在跑的 querier 仍用旧值（旧实现的静默失效）。这里先构造句柄、两侧共享。
    let tuning = ebpdns_resolver::production::QuerierTuning::from_config(&resolver_cfg);
    let querier = Arc::new(
        ProductionQuerier::new(
            runtime,
            cb,
            clock.clone(),
            resolver_cfg.timeout_ms,
            resolver_cfg.edns,
            resolver_cfg.edns_udp_size,
            resolver_cfg.padding,
            resolver_cfg.dnssec_0x20,
        )
        .with_tuning(tuning.clone()),
    );
    // **2.1.34（D4）**：缓存条目的最大存活时间（秒）—— 只用于“按时间触发快照”的节拍
    // （`min(1800 s, TTL/2)`），不是新配置键。`ttl_max` 与 `ttl` 取较大者，0 表示未配置。
    let cache_ttl_s = (resolver_cfg.ttl as u64).max(resolver_cfg.ttl_max as u64);
    let resolver = Resolver::new(resolver_cfg, tel.clone(), clock.clone(), querier);
    resolver.set_querier_tuning(tuning);
    resolver.set_runtime(runtime_for_resolver);
    // **2.1.19（F-01 修复：`warmup.*` 与在途 governor 在生产从未接线）**：
    // 这两个后台任务此前**只在** `Resolver::new_production` 里被 spawn，而
    // `new_production` 只被测试调用（`tests/production_tests.rs`）—— 生产装配走的是
    // `Resolver::new` + 手工补 `set_querier_tuning`/`set_runtime` ⇒ **任务从未启动**。
    // 实测：`warmup.enabled=true, queries=3` 启动 8s 内上游收到 **0** 条探测查询，
    // 即"上游连接池预热"与"在途上限 governor"两项功能**契约存在但不可达**。
    //
    // 修法：生产装配在 querier / runtime / tuning **全部就位之后**显式启动（顺序与
    // `new_production` 末尾一致，保证预热发的是真实数据面路径）。两者都是
    // `tokio::spawn` 出去的任务，失败不影响启动；进程退出时由 runtime 自动 abort。
    resolver.spawn_upstream_warmup();
    resolver.spawn_inflight_governor();

    // 6) 缓存恢复 + 持久化启动（**2.1.29：缓存持久化 v2**）。
    //
    // 这一处取代了 2.1.28 的 `restore_cache(...)` 直调：`cache_persist::startup`
    // 内部完成 §9.1 的完整启动序列 —— 取 `<cache_file>.lock` 的 flock、按前 8 KiB
    // 判格式（v2 manifest / v1 JSON / 缺失）、v2 走 `recover_v2`、v1 走**同一份**
    // `restore_cache_v1` 并尝试一次性迁移；任何失败都**不阻止启动**。
    //
    // `EBPDNS_CACHE_FORMAT=v1` 是**紧急回滚**开关（不新增配置键）：强制走 v1 读/写路径。
    // **2.1.50（FIX-PERSIST-TTL-CAP）**：复活 TTL 不超过正常 TTL 上限（`min(ttl, ttl_max)`）。
    //
    // `persist_ttl`（推荐配置 864000 = 10 天）表示"缓存最多保存 10 天、重启可复活"，
    // 但若把 10 天原样当作复活条目的 TTL：① 客户端会被回 10 天 TTL（已由 FIX-TTL-ADVERTISE
    // 封顶）；② prefetch 的入队判据是"剩余 TTL ≤ prefetch_trigger"，10 天永远够不到 ⇒
    // 复活条目最长 10 天不刷新，与"及时预取"直接冲突。
    //
    // 现在复活条目的 TTL 收敛到正常 TTL 上限，由 prefetch 在到期前续期；持久化仍保证
    // "重启后缓存还在"（文件里的条目全部可复活）。
    let persist_ttl = if persist_ttl > 0.0 {
        persist_ttl.min(cache_ttl_s as f64)
    } else {
        0.0
    };
    let persist_cfg = cache_persist::PersistCfg {
        enabled: cache_persist,
        file: cache_file.clone(),
        interval_s: cache_save_interval,
        persist_ttl,
        ttl_s: cache_ttl_s,
    };
    let persist = cache_persist::startup(&resolver, persist_cfg).await;
    if !cache_persist {
        // **2.1.18（修复项 10）**：`cache_persist=false` 时"重启清零"是**设计行为**，
        // 但必须**显式可见**（用户最容易把"重启后缓存空了"误判成故障）。
        tracing::warn!(
            "cache_persist=false：本次启动**不从磁盘恢复**缓存，缓存仅存在于内存中（重启即清零）"
        );
    }

    // 7) 起 DNS 监听（IPv4 + IPv6 **同时**监听：各自独立 socket，默认同端口）。
    //
    // 地址解析对齐 v1.9.162 的 `listen.udp/tcp` 语义（`host:port`），并**额外**容忍：
    // - 裸主机（`"0.0.0.0"`、`"127.0.0.1"`）——此前 `rsplit_once(':')` 取不到冒号即整条
    //   被丢弃并静默回退 127.0.0.1（用户以为在监听全网卡，实际只有回环）；
    // - IPv6（`"::"`、`"[::]"`、`"[::1]"`、`"2001:db8::1"`）；
    // - 字符串内嵌端口（`"0.0.0.0:53"`）——此前被完全忽略、端口只认 CLI/`dns_port`。
    //
    // `listen.udp6/tcp6` 缺省时按对应 v4 主机**智能映射**（**2.2.2 P1-02**）：
    // v4 wildcard/具体地址 ⇒ `[::]`（双栈）；v4 回环 ⇒ `[::1]`（只绑回环，不暴露）。
    // 显式关闭（`false` / `null` / `""`）→ 不监听 v6，且**不告警**（关闭是配置选择）。
    //
    // 端口优先级：CLI `--dns-udp-port/--dns-tcp-port` > 该键内嵌端口 > `dns_port` 键 > 5353；
    // `udp6`/`tcp6` 未写端口时**跟随对应 IPv4 的实际端口**（保证同端口双栈）。
    //
    // **2.1.16（功能 7）**：整段解析抽成 [`listen_binds`]，因此"启动时"与"热更新时"
    // 用的是**同一个**函数 —— 不可能出现"启动按 A 语义、reload 按 B 语义"的漂移。
    let (udp_binds, tcp_binds) = listen_binds(&cfg, &args);
    // 绑定失败（端口被占用 / 无权限 / 地址不可用）必须是**可读的致命错误 + 退出码 1**，
    // 而不是 panic：v1.9.162 走的是 `sys.exit(1)` + 明确文案；panic 会打出 Rust 回溯提示，
    // 对运维（systemd journal）毫无帮助，也违反本项目「生产路径不 panic」的约定。
    // IPv6 失败**不致命**：`DnsServer::start_multi_workers` 内部 WARN 并降级为仅 IPv4。
    //
    // **2.1.16（功能 1）**：走 `start_multi_workers` 并把 `udp_workers` 抖下去
    // （`0` = 自动 = CPU 核数且封顶 8；`1` = 与 2.1.15 逐位等价的单 socket 旧行为；
    // `N>1` = 每个 UDP 地址 N 个 `SO_REUSEPORT` socket，内核按 flow 哈希分流到多核）。
    // 端口占用语义不受影响：多 worker 路径在 bind 前先做显式占用预检，
    // 见 `dns.rs::probe_port_free`（REUSEPORT 会让"重复实例"静默通过）。
    let udp_workers = cfg_to_resolver(&cfg).udp_workers;
    // **2.1.16（功能 7）**：listen 热更新通道（`on_reload` 投递 → 监督任务执行）。
    let (rebind_tx, rebind_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let mut rebind_rx = Some(rebind_rx);
    let dns = match DnsServer::start_multi_workers(
        resolver.clone(),
        tel.clone(),
        &udp_binds,
        &tcp_binds,
        udp_workers,
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(
                udp = ?udp_binds,
                tcp = ?tcp_binds,
                error = %e,
                "DNS 监听失败（端口被占用 / 需要 CAP_NET_BIND_SERVICE / 地址不可用）"
            );
            eprintln!(
                "ebpdns: 无法监听 DNS：{e}\n\
                 提示：53 端口需要 root 或 CAP_NET_BIND_SERVICE；若已有其他 DNS 在运行请先停止它。"
            );
            std::process::exit(1);
        }
    };
    // 「如实」：endpoints 与启动日志一律用**实际绑定成功**的地址，而不是配置意图
    // （v6 绑定失败降级时，快照里就不会出现 udp6/tcp6，不会被伪造成「在监听」）。
    let udp_binds = dns.udp_bound().to_vec();
    let tcp_binds = dns.tcp_bound().to_vec();
    let endpoints = endpoints_of(&udp_binds, &tcp_binds);
    tracing::info!(
        udp = %endpoint_of(&endpoints, "udp"),
        udp6 = %endpoint_of(&endpoints, "udp6"),
        tcp = %endpoint_of(&endpoints, "tcp"),
        tcp6 = %endpoint_of(&endpoints, "tcp6"),
        v4_listening = udp_binds.iter().any(|a| a.is_ipv4())
            || tcp_binds.iter().any(|a| a.is_ipv4()),
        v6_listening = udp_binds.iter().any(|a| a.is_ipv6())
            || tcp_binds.iter().any(|a| a.is_ipv6()),
        "DNS 监听已启动（实际绑定见字段；\"-\" = 该协议族未监听；v6 缺省按 v4 回环收敛为 [::1]）"
    );

    // 8) AppState + API。
    let restart_notify = Arc::new(Notify::new());
    let restart = Arc::new(ebpdns_server::RestartSignal::default());
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let cfg_path = args.config.clone();
    let resolver_clone = resolver.clone();
    // F31 运行时基准：`api_host` 与 AppState 共享（RwLock）供 on_reload 热刷新；
    // `web_root` 是启动期固定值（`Option<PathBuf>`），热重载只告警「需重启生效」，
    // 故这里直接求值一次注入 state，不再需要 RwLock 包裹。
    let api_host_live = Arc::new(RwLock::new(api_host.clone()));
    let web_root = ebpdns_server::state::static_root_of(
        &cfg,
        std::env::var("EBPDNS_WEB_ROOT").ok().as_deref(),
    );
    let endpoints_live = Arc::new(RwLock::new(endpoints));
    // 「当前已生效」的只读段快照（listen 段与已 bind 地址同源），供 reload 对比告警。
    let listen_applied = cfg.get("listen").cloned().unwrap_or(Value::Null);
    let mut state = AppState {
        resolver: resolver.clone(),
        cfg: cfg_arc.clone(),
        cfg_path,
        telemetry: tel.clone(),
        api_host: api_host_live.clone(),
        api_port,
        // `web_root` 为启动期固定值（`Option<PathBuf>`）；热重载只在变更时告警需重启。
        web_root,
        restart: restart.clone(),
        endpoints: endpoints_live.clone(),
        on_reload: None,
        restart_notify: restart_notify.clone(),
        udp_dropped: dns.dropped(),
        applied: Arc::new(RwLock::new(cfg.clone())),
        // **2.1.22 阶段一**：`state/` 统一持久化事务（`None` = 按配置关闭/目录不可用）。
        state: Arc::new(state_ctx.clone()),
    };
    {
        // F31：热重载闭包先刷新可热改的运行时基准（`api.host`），否则手工改 api.host 后
        // `/api/reload` 仍按启动快照判定 Origin/CSRF → 合法请求 fail-closed 403。
        // `web_root` / api.port / listen.* 无法热改（静态根为启动期固定值、socket 已 bind），
        // apply_runtime_cfg 内部会记录「需重启生效」告警；故意不刷新 api_port，避免按新
        // 端口把可用请求误判为跨源。
        //
        // 闭包捕获 state 的克隆（内部全是 Arc），因此无需在闭包里重建 AppState；
        // `state.cfg` 已由调用方（PUT /api/config、POST /api/reload）先刷新。
        let hook_state = state.clone();
        let hook_resolver = resolver_clone.clone();
        let hook_runtime = runtime_for_hook.clone();
        // **2.3.0（P2-01/P3-01）**：启动期兼容 overlay 的快照；热重载复用它（不再做 DNS）。
        let hook_overlay = compat_overlay.clone();
        // **2.1.16（功能 7）**：listen 热更新的投递端。`on_reload` 是同步闭包，
        // 只做"投递"；真正的 bind/替换/回滚由监督任务串行执行（见下方 `dns_slot`）。
        let hook_rebind = rebind_tx.clone();
        state.on_reload = Some(Arc::new(
            move |new_cfg: &Value| -> Result<ebpdns_server::ReloadOutcome, ebpdns_server::ReloadError> {
            let updated = hook_state.apply_runtime_cfg(new_cfg, &listen_applied);
            if updated.is_empty() {
                tracing::debug!("配置热重载：运行时基准无变化");
            }
            // 2.1.16（功能 7）：`listen` 段可能已变 → 交给监督任务做"先 bind 新 socket
            // 成功后原子替换"，失败则回滚保留旧监听（绝不裸奔）。
            if hook_rebind.send(new_cfg.clone()).is_err() {
                tracing::warn!("listen 热更新通道已关闭（退出中），本次改动未生效");
            }
            // 以上次生效配置为基线重建：未被 cfg 覆盖的键保持现状（不再回退硬编码默认值）。
            let base = hook_resolver.config().clone();
            // **2.3.0（P2-01/P3-01）/ 2.3.1（P2-01）**：热重载**不做任何 DNS**（避免在
            // `state_txn` 临界区内停顿）：复用启动期 overlay + 本次的**仅字面量**扫描；
            // 显式 `allow_private_ip=false` 永远不会被 overlay 覆盖（apply 会跳过显式键）。
            //
            // **顺序不可调换（P2-01）**：必须先把新 `nat64_prefixes` 下发到连接层判据，
            // 再做扫描/overlay —— 否则"自定义 NAT64 前缀内的私网内嵌字面量"在扫描时
            // 仍按公网判定，heat reload 新增/修改这类上游会漏掉兼容与 WARN。
            // 非法值已被写路径 400；此处失败保留上一代判据（与 2.3.0 的错误处理一致）。
            if let Err(e) = apply_nat64_prefixes(new_cfg) {
                tracing::error!(err = %e, "NAT64 前缀热更新失败 ⇒ 保留上一代判据");
            }
            let mut overlay = hook_overlay.clone();
            let reload_hits =
                scan_upstream_connection_compat(new_cfg, Duration::from_millis(0), false);
            log_compat_hits(&reload_hits);
            overlay.merge(build_compat_overlay(&reload_hits));
            let mut rc = cfg_to_resolver_from(base, new_cfg);
            let overlay_applied = overlay.apply(&mut rc, new_cfg);
            if overlay_applied > 0 {
                tracing::debug!(
                    compat_overlay = overlay_applied,
                    "热重载应用内存兼容 overlay（不写盘）"
                );
            }
            // **2.2.0（能力 5）**：TLS 策略热更新 —— 换入新一代策略后，下一条需要
            // 新建 TLS 连接的查询自动用新 min-version / 根证书（已建立的连接不重建，
            // 与连接池既有语义一致）。策略非法时**保留上一代**并记 ERROR：
            // 写路径已经先拒过非法值（400），这里只是兜底。
            match build_tls_policy(&rc) {
                Ok(p) => hook_runtime.set_tls_policy(p),
                Err(e) => tracing::error!(err = %e, "TLS 策略非法 ⇒ 保留上一代策略"),
            }
            hook_resolver.reload(rc);
            // 规则索引：**统一走权威合并重建**（本地规则文件 + 订阅磁盘明细，本地在前）。
            //
            // 缺陷（P0）：此前 `Resolver::reload` 用 `cfg.rules`（只有逐条本地规则）
            // 重建索引，于是每次 `POST /api/reload` / `POST /api/reprobe` /
            // `PUT /api/config` 都会把 101146 条订阅规则从索引里摘掉：
            // 实测 `pipeline.rules` 101147 → 0、`status.rule_hits` 恒为 `{}`。
            // 这里在刷新配置之后按磁盘重建，保证「本地规则 + 订阅规则」始终同时在索引里。
            // **2.1.49（P0）**：重建结果必须回传给 reload 端点 —— 非法订阅/规则、
            // schema 失败、重建失败一律 5xx；`rebuild_all_disk_checked` 在失败时
            // **不替换旧索引**（见 subscribe::rebuild_all_disk_path 与
            // Resolver::try_rebuild_rules）。
            let outcome = ebpdns_server::subscribe::rebuild_all_disk_checked(&hook_state);
            if let Some(failure) = outcome.failure {
                tracing::error!(
                    code = failure.code(),
                    detail = failure.detail(),
                    indexed = outcome.stats.indexed,
                    rejected = outcome.stats.rejected,
                    dropped = outcome.stats.dropped,
                    "配置热重载失败 ⇒ reload 端点返回 5xx（旧规则索引保留）"
                );
                return Err(ebpdns_server::ReloadError::new(
                    failure.code(),
                    failure.detail(),
                ));
            }
            if outcome.stats.failed() {
                tracing::error!("配置热重载失败（旧口径 failed）⇒ reload 端点返回 5xx");
                return Err(ebpdns_server::ReloadError::new(
                    "rules_rebuild_failed",
                    "规则索引重建失败（保留旧索引）",
                ));
            }
            tracing::info!(
                updated = ?updated,
                indexed = outcome.stats.indexed,
                rejected = outcome.stats.rejected,
                dropped = outcome.stats.dropped,
                "配置热重载完成"
            );
            Ok(ebpdns_server::ReloadOutcome {
                indexed: outcome.stats.indexed,
                rejected: outcome.stats.rejected,
                dropped: outcome.stats.dropped,
            })
        }));
    }
    let app = ebpdns_server::build_router(state.clone());
    // 规则订阅周期更新任务（rule_sub_interval 秒，0=关闭）。
    ebpdns_server::subscribe::spawn_updater(state.clone());
    // **[历史归因]** F04：启动期就把「本地规则 + 订阅规则」装进索引（对齐 Python cli.run 的
    // `_load_local_rules() + _load_sub_rules()`）。此前只加载 cfg["rules"]，
    // 规则文件里的规则要等订阅刷新首个 tick（≥10s）才生效；配合订阅元信息
    // 未落盘的缺陷则永不生效。
    ebpdns_server::subscribe::rebuild_all_disk(&state);
    let api_addr: SocketAddr = format!("{api_host}:{api_port}")
        .parse()
        .unwrap_or_else(|_| ([127, 0, 0, 1], api_port).into());
    // 同上：API 绑定失败给可读错误 + exit(1)，不 panic。
    let listener = match TcpListener::bind(api_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%api_addr, error = %e, "API 监听失败");
            eprintln!(
                "ebpdns: 无法监听 API {api_addr}：{e}\n\
                 提示：检查 api.port 是否被其他进程占用，或改用其它端口。"
            );
            std::process::exit(1);
        }
    };
    tracing::info!(%api_addr, "API server 已启动");
    // ---- P1-3：启动预热**可配置且默认关闭** ----
    //
    // 旧实现无条件预热 6 个**硬编码**域名，而且调用的是不存在的路径
    // `ebpdns_resolver::ResolveOpts`（`ResolveOpts` 只在 `ebpdns_resolver::resolve`
    // 子模块里，未在 crate 根 re-export），因此 `cargo build --release --bin ebpdns`
    // 直接编译失败（P0-1 的第二个编译错误）。
    //
    // 现在：
    // - 默认**关闭**（不替用户查询任何域名，启动即静默）；
    // - 开启方式：`config.json` →
    //   `"warmup": {"enabled": true, "domains": ["www.example.com", ...]}`；
    // - 只走 `tracing` 日志（不再 `eprintln!` 绕过日志级别）；
    // - 每次预热都是普通缓存未命中查询（`silent=false, counted=true`），
    //   因此 QPS/total 计数与运维侧可观测性一致。
    let warmup_domains: Vec<String> = cfg
        .get("warmup")
        .filter(|w| w.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|w| w.get("domains").and_then(Value::as_array).cloned())
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if warmup_domains.is_empty() {
        // **2.1.20（A-13 修复：日志文案与事实不符）**：此前这里无条件写
        // "启动预热未开启（config: warmup.enabled=false，默认）"，而 `warmup_domains`
        // 的空只说明**域名列表为空** —— 审计实测 `warmup={"enabled":true,"queries":3}`
        // 且无 `domains` 时也打这一行 ⇒ 日志把"enabled=true 但没有域名"说成
        // "enabled=false（默认）"，与配置**直接矛盾**。
        // 现在把 `enabled` 的真值一并打出，并把原因说准（缺 domains ≠ 功能关闭）。
        let warmup_enabled = state.resolver.config().warmup_enabled;
        tracing::debug!(
            warmup_enabled,
            "启动预热跳过：`warmup.domains` 为空（注意：这与 `warmup.enabled` 无关，\
             enabled={warmup_enabled}；如需预热请配置 warmup.domains）"
        );
    } else {
        let resolver_warm = state.resolver.clone();
        let n = warmup_domains.len();
        tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
            for d in &warmup_domains {
                let opts = ebpdns_resolver::resolve::ResolveOpts {
                    silent: false,
                    counted: true,
                    force_refresh: false,
                    client_ip: None,
                    depth: 0,
                    trace: false,
                    ttl_cap: None,
                    // **阶段 3-14**：预热只写**非 DNSSEC** 变体（`dnssec=false`；
                    // 预热查询本身不带 EDNS DO）。
                    dnssec: false,
                };
                // `resolve(self: Arc<Self>, …)` 按值取 Arc，循环里必须 clone。
                let _ = resolver_warm.clone().resolve(d, "A", opts).await;
            }
            tracing::info!(domains = n, "启动预热完成");
        });
    }

    let api_handle = tokio::spawn(async move {
        if let Err(e) = ebpdns_server::serve_http(app, listener).await {
            tracing::error!("API server 退出: {e}");
        }
    });

    // spawn resolver 后台任务（预取/测速）。
    let mut bg = resolver.spawn_background_tasks();

    // 6b) **周期落盘**（2.1.19 修复项 10）：把控制台承诺的"每 N 秒保存"真正实现。
    //
    // 与"优雅退出落盘"的关系：两者**互补**，不是替代 ——
    //   - 周期任务：进程被 `kill -9` / 崩溃 / 断电时，最多丢 `cache_save_interval` 秒；
    //   - 优雅退出：SIGTERM/SIGINT（`systemctl stop/restart`）时**必落盘**，一条不丢。
    //
    // **2.1.29（v2）**：v2 模式下这一拍只做"刷新 manifest / 视阈值 compact"，
    // WAL 的 `fdatasync` 由 actor 自己的 ≤1 s 节拍负责 ⇒ 丢失窗口从 ≤60 s 收紧到 ≤1 s。
    // `cache_save_interval=0` 时**不启动周期拍**（行为逐位回到 v1：只在优雅退出落盘）。
    if cache_persist && cache_save_interval > 0 && persist.mode() == cache_persist::Mode::V2 {
        let cp = persist.handle();
        let secs = cache_save_interval;
        let bg_save = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs.max(1)));
            // 第一次 tick 立即到期 → 跳过（刚恢复完没必要立刻写一遍）。
            tick.tick().await;
            loop {
                tick.tick().await;
                cp.on_tick();
            }
        });
        bg.push(bg_save);
        tracing::info!(
            interval_s = secs,
            "缓存定期落盘已启用（v2：WAL ≤1 s fsync + 每 {}s 刷新 manifest；0 = 关闭）；文件: {}",
            secs,
            cache_file.display()
        );
    } else if cache_persist && cache_save_interval > 0 {
        // v1 模式（`EBPDNS_CACHE_FORMAT=v1` 或迁移失败）：保留 2.1.28 的全量 JSON 落盘。
        let resolver_bg = resolver.clone();
        let path_bg = cache_file.clone();
        let secs = cache_save_interval;
        let bg_save = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs.max(1)));
            // 第一次 tick 立即到期 → 跳过（刚恢复完没必要立刻写一遍）。
            tick.tick().await;
            loop {
                tick.tick().await;
                save_cache_v1(&resolver_bg, &path_bg).await;
            }
        });
        bg.push(bg_save);
        tracing::info!(
            interval_s = secs,
            "缓存定期落盘已启用（**v1 模式**）；文件: {}",
            cache_file.display()
        );
    } else if cache_persist {
        tracing::info!("缓存定期落盘**未启用**（cache_save_interval=0）：只在优雅退出时落盘");
    }

    // 8b) **2.1.16（功能 7）：listen 热更新监督任务。**
    //
    // `on_reload` 是**同步**闭包（由 API 处理器在持锁时调用），它只能把"新配置"
    // 投进 channel；真正的 `DnsServer::rebind`（async，要 bind socket）在这里**串行**
    // 执行 —— 串行化同时保证连续快速 reload 不会并发 rebind 同一个 `DnsServer`。
    let dns_slot = Arc::new(tokio::sync::Mutex::new(Some(dns)));
    if let Some(mut rx) = rebind_rx.take() {
        let slot = dns_slot.clone();
        let args_for_rebind = args.clone();
        tokio::spawn(async move {
            while let Some(new_cfg) = rx.recv().await {
                let (udp, tcp) = listen_binds(&new_cfg, &args_for_rebind);
                let mut guard = slot.lock().await;
                let Some(server) = guard.as_mut() else { break };
                if server.udp_bound() == udp.as_slice() && server.tcp_bound() == tcp.as_slice() {
                    tracing::debug!("listen 未变化，跳过 rebind");
                    continue;
                }
                match server.rebind(&udp, &tcp).await {
                    Ok(()) => {
                        tracing::info!(udp = ?udp, tcp = ?tcp, "listen 热更新成功（不停机）")
                    }
                    // **失败必须回滚并保留旧监听**：`rebind` 内部保证任何 v4 bind 失败
                    // 都在 spawn 新循环 / 停旧循环**之前**返回 Err，旧 socket 未被触碰。
                    Err(e) => tracing::error!(
                        error = %e,
                        want_udp = ?udp,
                        want_tcp = ?tcp,
                        kept_udp = ?server.udp_bound(),
                        kept_tcp = ?server.tcp_bound(),
                        "listen 热更新失败：已回滚，**旧监听完整保留**（服务未受影响）"
                    ),
                }
            }
        });
    }
    // 9) 等待退出信号（SIGTERM/SIGINT）或 restart 通知。
    let restart_fired = restart_notify.clone();
    let sig = tokio::spawn(shutdown_signal());
    tokio::select! {
        _ = sig => {
            tracing::info!("收到停止信号(SIGTERM/SIGINT)，开始优雅退出");
        }
        _ = restart_fired.notified() => {
            tracing::info!("收到 /api/restart，准备以退出码 3 重启");
        }
    }

    // 10) 优雅退出：停 DNS/API → 缓存落盘 → resolver shutdown。
    if let Some(server) = dns_slot.lock().await.take() {
        server.shutdown().await;
    }
    api_handle.abort();
    for h in bg {
        h.abort();
    }
    if cache_persist {
        // **2.1.29**：v2 = flush WAL + 写 manifest（毫秒级）；v1 = 全量 JSON（与 2.1.28 相同）。
        if persist.is_v2() {
            persist.shutdown().await;
        } else {
            save_cache_v1(&resolver, &cache_file).await;
        }
    } else {
        tracing::warn!("cache_persist=false：退出时**不落盘**缓存（下次启动缓存为空）");
    }
    resolver.shutdown();
    tracing::info!("退出完成");

    // /api/restart → 退出码 3（systemd on-failure 拉起）。
    if restart.requested.load(std::sync::atomic::Ordering::SeqCst) {
        std::process::exit(3);
    }
}

/* ---------------- 配置 ---------------- */

/// 加载配置 JSON（无文件则默认）。
/// **2.1.20（A-03）**：启动期把**整份配置**里越界的**整数键**夹取到权威区间，并逐键 WARN。
///
/// 语义（**与写路径同源**）：判据表 = `ebpdns_resolver::config::CONFIG_RANGES`
/// （`validate_write` 用的同一张表）⇒ "启动接受的域" ≡ "写路径接受的域"。
///
/// 返回被夹取的 `(键, 原值, 新值)` 列表（供单测断言与日志）。
/// 只处理**表里有的整数键**：其它键（枚举/布尔/浮点/嵌套）由 `validate_schema` 在
/// `check-config` 路径逐条诊断；这里的目标是**保证写路径不会因为文件里的历史坏值而失败**。
pub fn clamp_out_of_range_config(cfg: &mut Value) -> Vec<(String, u64, u64)> {
    let mut fixed = Vec::new();
    let Some(obj) = cfg.as_object_mut() else {
        return fixed;
    };
    for (k, lo, hi) in ebpdns_resolver::config::CONFIG_RANGES {
        let Some(v) = obj.get(*k) else { continue };
        // 只动"是整数但越界"的键：类型不对的留给 validate_schema 报错，
        // 悄悄把字符串转成数字反而会掩盖配置错误。
        let Some(n) = v.as_u64() else { continue };
        if n < *lo || n > *hi {
            let new = n.clamp(*lo, *hi);
            obj.insert((*k).to_string(), json!(new));
            tracing::warn!(
                key = k,
                old = n,
                new = new,
                min = lo,
                max = hi,
                "**配置启动校验：`{}` = {} 超出允许区间 [{}, {}] → 已夹取为 {}**。\
                 磁盘文件尚未被本步改动：启动流程会先按 `changed` 生成 \
                 `config.json.bak.v{{from|v4}}-<ts>` 备份（失败则拒绝启动），随后由 state \
                 首次提交把夹取结果写回 config.json（也可用 `ebpdns migrate-config` 手工完成并备份）；\
                 不夹取的话，控制台此后**任何**保存都会被 400 拒绝（整份提交）。",
                k,
                n,
                lo,
                hi,
                new
            );
            fixed.push(((*k).to_string(), n, new));
        }
    }
    fixed
}

/// **2.1.19（F-08）**：在**日志初始化之前**从配置文件里"偷看" `log_level` / `log_format`。
///
/// 为什么需要：`init_tracing` 必须尽早调用（否则启动期日志落在默认级别），
/// 而两个日志键躲在配置文件里 ⇒ 必须**先读一次文件**。这里刻意做成**纯 peek**：
/// 读不到/解析失败/类型不对一律返回 `None`（**绝不报错、绝不改动 `cfg`**），
/// 因此对既有启动路径零影响；真正的配置加载仍在后面按原顺序执行。
///
/// 优先级（见 `init_tracing` 的调用点）：CLI 参数 > `RUST_LOG` 环境变量 >
/// **本函数读到的配置值** > 内置默认。
fn peek_log_config(path: Option<&std::path::Path>) -> (Option<String>, Option<LogFormat>) {
    let Some(p) = path else {
        return (None, None);
    };
    let Ok(s) = std::fs::read_to_string(p) else {
        return (None, None);
    };
    let Ok(v) = serde_json::from_str::<Value>(&s) else {
        return (None, None);
    };
    let level = v
        .get("log_level")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    // `log_format` 接受 `plain`/`text`（等价）与 `json`；其它值忽略（由 `validate_schema`
    // 在正式加载时给出告警，不在 peek 阶段报错）。
    let fmt = match v
        .get("log_format")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("json") => Some(LogFormat::Json),
        Some("plain") | Some("text") => Some(LogFormat::Plain),
        _ => None,
    };
    (level, fmt)
}

/// 配置来源（**2.1.23 / DEF-222-02**）：区分"真的读到了文件"与"回落到内置默认"。
///
/// 为什么需要这个区分：`state_dir` 的默认值是**生产路径**
/// `/var/lib/ebpdns/state`。2.1.22 里"配置解析失败 ⇒ 用默认配置继续"会让
/// `resolve_state_dir` 取不到 `state_dir` ⇒ 静默落到生产目录，**隔离实例因此去读写了
/// 生产状态目录**（审计实测）。默认路径只允许在"配置可信"或"显式指定"时启用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigOrigin {
    /// 配置文件读取并解析成功。
    FileOk,
    /// **没有**给 `--config` 且默认路径不存在（全新安装）⇒ 用内置默认是合法的。
    NoFileFresh,
    /// 配置文件**存在但读不出来 / 不是合法 JSON** ⇒ 配置不可信（默认 fail-closed）。
    FileBroken,
}

/// 配置加载结果。
struct LoadedConfig {
    /// 配置值（`FileBroken` + `--allow-bad-config` 时是内置默认）。
    cfg: Value,
    /// 来源（决定 `state_dir` 是否允许用默认值）。
    origin: ConfigOrigin,
}

fn load_config(path: Option<&std::path::Path>) -> LoadedConfig {
    let Some(p) = path else {
        return LoadedConfig {
            cfg: default_config(),
            origin: ConfigOrigin::NoFileFresh,
        };
    };
    match std::fs::read_to_string(p) {
        Ok(s) => match serde_json::from_str::<Value>(&s) {
            Ok(v) => LoadedConfig {
                cfg: v,
                origin: ConfigOrigin::FileOk,
            },
            Err(e) => {
                tracing::error!("**配置解析失败**({e})：{}", p.display());
                LoadedConfig {
                    cfg: default_config(),
                    origin: ConfigOrigin::FileBroken,
                }
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 显式给了 `--config` 但文件不存在 ⇒ 同"配置不可信"（用户以为在读它）。
            tracing::error!("**配置文件不存在**：{}（{e}）", p.display());
            LoadedConfig {
                cfg: default_config(),
                origin: ConfigOrigin::FileBroken,
            }
        }
        Err(e) => {
            tracing::error!("**配置文件不可读**：{}（{e}）", p.display());
            LoadedConfig {
                cfg: default_config(),
                origin: ConfigOrigin::FileBroken,
            }
        }
    }
}

/// **[历史归因]** 默认配置（与 Python config.py DEFAULTS 同口径；listen/api/web_root 为只读段）。
fn default_config() -> Value {
    json!({
        "api": {
            "host": "0.0.0.0",
            "port": 8353,
            "token": "",
            // **2.3.0（P3-02）**：受信反代列表（空 = 不信任任何 X-Forwarded-For）。
            // 仅当 TCP 对端在该列表内才采信 XFF（取最右侧非受信地址做限速来源键）。
            "trusted_proxies": [],
        },
        "listen": {
            "udp": "0.0.0.0:53",
            "tcp": "0.0.0.0:53",
            "udp6": "[::]:53",
            "tcp6": "[::]:53",
        },
        "web_root": "",
        "dns_port": 53,
        "cache_size": 131072,
        "cache_policy": "s3fifo",
        "cache_bytes": 268435456,
        "max_entry_bytes": 65536,
        "negative_pct": 20,
        // ---- **2.2.0（能力 5）：TLS 策略 3 键** ----
        // 出站加密上游（DoH/DoH3）的协议版本下限；DoH3（QUIC）恒 TLS 1.3。
        // 始终严格校验证书链 + 主机名 + 有效期，**没有**"跳过校验"开关。
        "tls_min_version": "1.2",
        // 自定义 CA（PEM 路径）；空串 = 只用系统根。非法/不可读 ⇒ 拒绝启动（fail-closed）。
        "tls_ca_file": "",
        // 是否加载系统 CA bundle（可与 tls_ca_file 并存）。
        "tls_use_system_roots": true,
        "cache_save_interval": 60,
        "ttl": 600,
        "ttl_min": 5,
        "ttl_max": 600,
        "neg_ttl_max": 300,
        // 2.1.12 优化项 ①：RFC 8020 父域 NXDOMAIN 推导体。
        // 采纳一次权威 NXDOMAIN 后登记该名字，其后该名字自身或其子域的查询直接回
        // NXDOMAIN 且零上游请求（RFC 8020 §Abstract）。默认开启的理由见
        // `ebpdns-resolver/src/config.rs::rfc8020_infer` 的字段注释；
        // 置 false 与 2.1.11 逐位等价（有单测门禁）。
        "rfc8020_infer": true,
        // 登记/匹配深度上限（标签数）。> 本值不登记也不匹配（防过度泛化）。
        "rfc8020_max_labels": 8,
        // ---- 2.1.16 新增键（schema version 2；迁移见 `migrate_schema`）----
        // 配置 schema 版本：1 = 2.1.0..2.1.15（无本键）；2 = 2.1.16。
        "config_version": ebpdns_resolver::config::CURRENT_CONFIG_VERSION,
        // ① 收包并行化：0 = 自动（CPU 核数，封顶 8）；1 = **退回 2.1.15 单 socket 行为**；
        //    N>1 = 每个 UDP 地址 N 个 SO_REUSEPORT socket（内核按 flow 哈希分流到多核）。
        "udp_workers": 0,
        // ② 在途查询合并：同 CacheKey 的并发 miss 只发一次上游，其余等共享结果。
        "single_flight": true,
        // ⑨ 上游连接池预热：构造/热重载后为每个启用上游异步发 N 条探测查询，
        //    把 TLS/QUIC 会话与上游滑窗样本一次建好（避免首批查询承担握手 RTT）。
        "warmup": { "enabled": true, "queries": 2, "timeout_ms": 3000 },
        "serve_stale": true,
        "stale_ttl": 3600,
        "cache_persist": true,
        "persist_ttl": 864000,
        "prefetch": true,
        // **2.1.20（F-02）**：预取调参键（此前 `prefetch_interval` 没有 JSON 键、
        // `prefetch_trigger`/`prefetch_target` 是死字段）；默认值与
        // `ResolverConfig::default()` 逐项一致。
        "prefetch_interval": 60,
        // **2.1.50（FIX-PREFETCH-SWEEP）**：trigger=400（< ttl_max，命中即入队续期）；
        // target=600（续期后 TTL 上限）；max=4096（每轮全量补扫预算，≈17 qps）。
        "prefetch_trigger": 400,
        "prefetch_target": 600,
        "prefetch_max": 4096,
        "speed_test": true,
        "speed_interval_ms": 5000,
        "speed_timeout_ms": 300,
        "ip_speed_check": true,
        "ip_speed_probe": "both",
        "ip_speed_cache_ttl": 60,
        "fallback": true,
        "max_parallel_upstreams": 4,
        // **2.1.15（P1）**：单上游在途请求上限（0 = 关闭闸门，退回 2.1.14 行为）。
        // 默认 32：低并发零行为变更；高并发下把排队从上游侧搬回本进程侧。
        "upstream_max_inflight": ebpdns_resolver::config::DEFAULT_UPSTREAM_MAX_INFLIGHT,
        "timeout_ms": 1500,
        "nxdomain_quorum": 2,
        // **2.2.6（P2-A2）**：混合负票处置策略（nodata | servfail，默认 nodata）。
        "negative_mixed_policy": "nodata",
        // **2.3.0（P3-03）**：NAT64 前缀（仅 /96）—— 用于按内嵌 IPv4 判定 SSRF。
        // 默认 well-known；自定义运营商/企业前缀在此追加（如 "2a00:64::/96"）。
        "nat64_prefixes": ["64:ff9b::/96"],
        "circuit_fails": 3,
        "circuit_open_s": 30,
        // 2.1.8 优化项 5：连续打开按 min(open_s*2^(k-1), circuit_open_max_s) 指数退避。
        "circuit_open_max_s": 120,
        // 2.1.8 优化项 2：0 = 自动（min(health_probe_timeout_ms, timeout_ms)，下限 250ms）。
        "probe_timeout_ms": 0,
        // 2.1.8 优化项 3：健康时先发 1 个上游，hedge_after_ms 未回再追加剩余候选。
        "adaptive_parallel": true,
        // 2.1.11 优化项 3：本键退化为「冷启动兜底 / p90 不可用时的回退值」——
        // 有实测样本时对冲时刻 = 候选 p90 × hedge_slowest_factor。
        "hedge_after_ms": 300,
        // 2.1.11 优化项 3：逐上游 p90 对冲因子，默认 1.0（零行为风险，见 config.rs 注释）。
        "hedge_slowest_factor": 1.0,
        // 2.1.8 优化项 4：timeout = clamp(k*eff_lat, min_ms, timeout_ms)。
        // **下限默认 = timeout_ms(1500) → 默认不收紧（与 v1.9.162 固定超时等价）**；
        // 实测下限 1000ms 会让 61ms 均值的最快上游失败率 0%→9.5% 并触发熔断级联，
        // 故不作为默认。要启用请下调 adaptive_timeout_min_ms（建议 ≥1000）并自测 A/B。
        "adaptive_timeout": true,
        "adaptive_timeout_k": 8.0,
        "adaptive_timeout_min_ms": 1500,
        // 2.1.12 优化项 ②：上游评分复合键的成功率惩罚下限（默认 0.5 → 惩罚最大 ×2.0）。
        // score = p90 × (1/max(sr, 本值)) × 绝对延迟惩罚（p90 > 800ms 额外 ×1.5，常量）。
        "rating_sr_floor": 0.5,
        "ipv6": true,
        "prefer_ipv4": false,
        "ipv4_first": true,
        "edns": true,
        "edns_udp_size": 1232,
        "edns_client_max_size": 1232,
        "edns_client_subnet": "",
        "padding": true,
        "dnssec_0x20": true,
        // ---- 阶段 3-14：缓存键变体（两个布尔键；出厂默认见 resolver config.rs）----
        // `dnssec_cache_variants`：DO 位参与缓存键（默认 true ⇒ DO 与非 DO 不共用条目）；
        // `ecs_cache_variants`：ECS 参与缓存键（默认 false；**当前 ECS 不外发**，
        //   置 true 只会打一条 WARN，不按客户端子网分裂 —— 见 config.rs 字段注释）。
        "dnssec_cache_variants": true,
        "ecs_cache_variants": false,
        "rebind_protection": true,
        "health_check_interval": 60,
        "health_probe_domain": "www.baidu.com",
        "health_probe_timeout_ms": 2000,
        "bootstrap_dns": ["223.5.5.5:53"],
        "log_level": "info",
        "log_format": "plain",
        "rule_sub_interval": 3600,
        // **预设（来自 237 当前配置，2.2.6）**：34 条，品牌分组、组内 DoH3 优先；
        // 29 enabled / 5 disabled。顺序 = 237 `/api/config` 原序，不得重排。
        "upstreams": [
            {
                "id": "ali-doh3",
                "name": "AliDNS DoH3",
                "proto": "doh3",
                "host": "dns.alidns.com",
                "addr": "dns.alidns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "ali-ip-doh3",
                "name": "AliDNS IP DoH3",
                "proto": "doh3",
                "host": "223.5.5.5",
                "addr": "223.5.5.5",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "ali-ip2-doh3",
                "name": "AliDNS IP DoH3 #2",
                "proto": "doh3",
                "host": "223.6.6.6",
                "addr": "223.6.6.6",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "ali-doh",
                "name": "AliDNS DoH",
                "proto": "doh",
                "host": "dns.alidns.com",
                "addr": "dns.alidns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "ali-ip-doh",
                "name": "AliDNS IP DoH",
                "proto": "doh",
                "host": "223.5.5.5",
                "addr": "223.5.5.5",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "ali-ip2-doh",
                "name": "AliDNS2 IP DoH",
                "proto": "doh",
                "host": "223.6.6.6",
                "addr": "223.6.6.6",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "dnspod-1212-doh",
                "name": "DNSPod 1.12.12.12 DoH",
                "proto": "doh",
                "host": "1.12.12.12",
                "addr": "1.12.12.12",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "dnspod-ip-doh",
                "name": "DNSPod IP DoH",
                "proto": "doh",
                "host": "120.53.53.53",
                "addr": "120.53.53.53",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "dnspod-doh",
                "name": "DNSPod DoH",
                "proto": "doh",
                "host": "doh.pub",
                "addr": "doh.pub",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": false,
            },
            {
                "id": "cf-doh3",
                "name": "Cloudflare DoH3",
                "proto": "doh3",
                "host": "cloudflare-dns.com",
                "addr": "cloudflare-dns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "cf-1.0.0.1-doh",
                "name": "Cloudflare 1.0.0.1 DoH",
                "proto": "doh",
                "host": "1.0.0.1",
                "addr": "1.0.0.1",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "cf-doh",
                "name": "Cloudflare DoH",
                "proto": "doh",
                "host": "cloudflare-dns.com",
                "addr": "cloudflare-dns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "cf-mozilla-doh",
                "name": "Cloudflare Firefox DoH",
                "proto": "doh",
                "host": "mozilla.cloudflare-dns.com",
                "addr": "mozilla.cloudflare-dns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "google-doh3",
                "name": "Google DoH3",
                "proto": "doh3",
                "host": "dns.google",
                "addr": "dns.google",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": false,
            },
            {
                "id": "google-8.8.4.4-doh",
                "name": "Google 8.8.4.4 DoH",
                "proto": "doh",
                "host": "8.8.4.4",
                "addr": "8.8.4.4",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "google-doh",
                "name": "Google DoH",
                "proto": "doh",
                "host": "dns.google",
                "addr": "dns.google",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "google-ip-doh",
                "name": "Google IP DoH",
                "proto": "doh",
                "host": "8.8.8.8",
                "addr": "8.8.8.8",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "quad9-doh3",
                "name": "Quad9 DoH3",
                "proto": "doh3",
                "host": "dns.quad9.net",
                "addr": "dns.quad9.net",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": false,
            },
            {
                "id": "quad9-dns10-doh",
                "name": "Quad9 Unfiltered DoH",
                "proto": "doh",
                "host": "dns10.quad9.net",
                "addr": "dns10.quad9.net",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "quad9-doh",
                "name": "Quad9 DoH",
                "proto": "doh",
                "host": "dns.quad9.net",
                "addr": "dns.quad9.net",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "adguard-unfiltered-doh",
                "name": "AdGuard Unfiltered DoH",
                "proto": "doh",
                "host": "unfiltered.adguard-dns.com",
                "addr": "unfiltered.adguard-dns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "adguard-doh",
                "name": "AdGuard DoH",
                "proto": "doh",
                "host": "dns.adguard.com",
                "addr": "dns.adguard.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": false,
            },
            {
                "id": "nextdns-doh3",
                "name": "NextDNS DoH3",
                "proto": "doh3",
                "host": "doh3.dns.nextdns.io",
                "addr": "doh3.dns.nextdns.io",
                "port": 443,
                "url": "/4d5525",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "nextdns-doh",
                "name": "NextDNS DoH",
                "proto": "doh",
                "host": "dns.nextdns.io",
                "addr": "dns.nextdns.io",
                "port": 443,
                "url": "/4d5525",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "360-doh",
                "name": "360 Safe DNS DoH",
                "proto": "doh",
                "host": "doh.360.cn",
                "addr": "doh.360.cn",
                "port": 443,
                "url": "/dns-query",
                "group": "domestic",
                "enabled": true,
            },
            {
                "id": "opendns-doh",
                "name": "OpenDNS DoH",
                "proto": "doh",
                "host": "doh.opendns.com",
                "addr": "doh.opendns.com",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "hinet-doh",
                "name": "HiNet DoH",
                "proto": "doh",
                "host": "dns.hinet.net",
                "addr": "dns.hinet.net",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "mullvad-doh",
                "name": "Mullvad DoH",
                "proto": "doh",
                "host": "doh.mullvad.net",
                "addr": "doh.mullvad.net",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "wikimedia-doh",
                "name": "Wikimedia DoH",
                "proto": "doh",
                "host": "wikimedia-dns.org",
                "addr": "wikimedia-dns.org",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "iij-doh",
                "name": "IIJ Public DNS DoH",
                "proto": "doh",
                "host": "public.dns.iij.jp",
                "addr": "public.dns.iij.jp",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "libredns-doh",
                "name": "LibreDNS DoH",
                "proto": "doh",
                "host": "doh.libredns.gr",
                "addr": "doh.libredns.gr",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "cleanbrowsing-doh",
                "name": "CleanBrowsing Security DoH",
                "proto": "doh",
                "host": "doh.cleanbrowsing.org",
                "addr": "doh.cleanbrowsing.org",
                "port": 443,
                "url": "/doh/security-filter",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "controld-doh",
                "name": "ControlD Free p1 DoH",
                "proto": "doh",
                "host": "freedns.controld.com",
                "addr": "freedns.controld.com",
                "port": 443,
                "url": "/p1",
                "group": "global",
                "enabled": true,
            },
            {
                "id": "dnssb-doh",
                "name": "DNS.SB DoH",
                "proto": "doh",
                "host": "doh.dns.sb",
                "addr": "doh.dns.sb",
                "port": 443,
                "url": "/dns-query",
                "group": "global",
                "enabled": false,
            },
        ],
        "rules": [],
        "rule_subscriptions": [
            {
                "url": "https://anti-ad.net/adguard.txt",
                "action": "block",
                "group": "global",
            },
        ],
        "cache_file": "/var/lib/ebpdns/ebpdns-cache.json",
        "cache_save_interval": 60,
        // ---- **2.1.22 阶段一（schema version 3）新增键** ----
        // 统一持久化事务的 `state/` 目录（`commit.json` + `history/` + `rules.json`
        // + `subscriptions.json` 所在）。**可配置**（见 `CONVENTIONS.md`）；默认值
        // 与 systemd unit 的 `ReadWritePaths=/etc/ebpdns /var/lib/ebpdns`
        // （`packaging/systemd/ebpdns.service:53`）**一致** ⇒ 默认部署无需改 unit。
        // 自定义路径时**必须同步改 unit 的 `ReadWritePaths`**，否则服务会被
        // `ProtectSystem=strict` 挡在只读边界外（启动时会有 WARN 指明这一点）。
        "state_dir": "/var/lib/ebpdns/state",
        // 统一持久化事务总开关。`true`（默认）= 三处写者（config / rules /
        // subscriptions）经同一个两阶段提交；`false` = **逐位退回 2.1.21** 的
        // "各写者各自原子写"（供排障/回退用，不推荐长期关闭）。
        "state_persist": true,
    })
}

/// **2.3.3（P3-03）**：启动期归一/迁移的**统一结果** —— 写前备份的判据由它决定。
///
/// 2.3.2 的备份只看 `config_version < 4`，于是"已是 v4 但仍有 `host:port`" / "v4 缺默认
/// 顶层键或 `api.trusted_proxies`" 这些**同样会在 state 首次提交时写盘**的变更没有备份。
/// 2.3.3 起：任何启动期内存改写都记进 `changed`，备份只看 `changed`（与版本解耦）。
#[derive(Debug, Default, Clone)]
struct StartupMigration {
    /// 启动读到的原始 `config_version`（备份名 `.bak.v{from}` 用它）。
    from: u32,
    /// 人类可读的迁移/归一步骤（日志与单测断言用）。
    steps: Vec<String>,
    /// 本次启动是否发生了 schema 版本迁移（`from < CURRENT_CONFIG_VERSION`）。
    schema_migrated: bool,
    /// 本次启动是否对内存配置做了**任何**改写（schema 迁移 / 默认顶层键补齐 /
    /// `api.trusted_proxies` 补齐 / `host:port` 归一 / 运行期路径键注入 /
    /// 越界整数夹取 / 显式 CLI 覆盖）。
    changed: bool,
    /// 本次补齐的缺失顶层键数。
    added_top_level: usize,
    /// 本次注入的运行期路径键数（`rule_local_file` / `rule_sub_file`）。
    injected_path_keys: usize,
    /// **2.3.4（P3-01）**：本次越界整数被夹取的键数（与 schema 迁移解耦）。
    clamped: usize,
    /// **2.3.4（P3-01）**：本次被显式 CLI 覆盖**且取值确实变化**的项数。
    cli_overrides: usize,
}

/// 配置迁移：补齐 `default_config()` 里有而文件里缺的顶层键（缺失才补，不覆盖用户值），
/// 并把 `rule_local_file` / `rule_sub_file` 注入为 config.json 同目录下的独立文件路径
/// （对齐 v1.9.162 `config.py:134-145` 的运行时注入）。
///
/// **2.3.3（P3-03）**：返回 [`StartupMigration`]（本次启动到底改了什么）—— 启动备份不再用
/// `config_version` 当判据（那会漏掉 v4 残留形态），而是用返回值里的 `changed`。
fn migrate_cfg(cfg: &mut Value, cfg_path: Option<&std::path::Path>) -> StartupMigration {
    let mut report = StartupMigration::default();
    let defaults = default_config();
    if let (Some(dst), Some(src)) = (cfg.as_object_mut(), defaults.as_object()) {
        for (k, v) in src {
            // **2.3.3（P3-03）**：`rules` 是 2.1.22 之前的**镜像键**（真源 =
            // `state/rules.json`）。v3+ 的持久化写者会在提交时把它从 `config.json` 删除，
            // 若在这里补回，每次启动都会"检测到变更"（补 rules）→ state 提交又删除 ⇒
            // 永远偏移：既会重复生成备份，也让 `config.json` 形状在 82/83 键之间摆动。
            // 与 `missing_default_keys` 的排除口径一致：`rules` 不参与启动补键。
            if k == "rules" {
                continue;
            }
            // 只读段（api/listen/web_root）也补齐，便于控制台回显。
            if !dst.contains_key(k) {
                dst.insert(k.clone(), v.clone());
                report.added_top_level += 1;
            }
        }
    }
    let dir = cfg_path
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    // **2.4.1（P2-01/P2-02）**：注入值必须与消费侧（`rules_admin::resolve_rel_to_config` /
    // `subscribe::subs_path`，F30）的解析口径一致，且**不丢路径字节**。
    //
    // * 2.4.0 直接注入 `dir.join(name)`：`--config sub/config.json`（相对路径）时得到**相对值**
    //   `sub/rules_local.json`，消费侧又按 config.json 所在目录解析 ⇒ 实际
    //   `sub/sub/rules_local.json`（镜像 / 订阅明细写到错误的嵌套目录，P2-02）；
    // * 目录含非 UTF-8 字节时 `display()` 把非法字节换成 U+FFFD ⇒ 注入值指向不存在的目录
    //   （订阅明细读写、旧二进制镜像全部落到错路径，P2-01）。
    //
    // 修法：能**无损**表示就注入绝对路径；否则（非 UTF-8 目录）注入**相对文件名**，
    // 由消费侧按 config.json 所在目录解析（字节保真）。
    let abs_dir = if dir.is_absolute() {
        dir.clone()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&dir))
            .unwrap_or_else(|_| dir.clone())
    };
    let abs_dir_utf8 = abs_dir.to_str().is_some();
    if !abs_dir_utf8 {
        tracing::warn!(
            dir = %abs_dir.display(),
            "配置目录不是 UTF-8：`rule_local_file` / `rule_sub_file` 注入为**相对文件名**\
             （消费侧按 config.json 同目录解析，保留原始字节；JSON 无法承载非 UTF-8 绝对路径）"
        );
    }
    for (key, name) in [
        ("rule_local_file", "rules_local.json"),
        ("rule_sub_file", "rules_sub.json"),
    ] {
        let has = cfg
            .get(key)
            .and_then(Value::as_str)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has {
            let injected = if abs_dir_utf8 {
                abs_dir
                    .join(name)
                    .to_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| name.to_string())
            } else {
                name.to_string()
            };
            cfg[key] = json!(injected);
            report.injected_path_keys += 1;
        }
    }
    if report.added_top_level > 0 || report.injected_path_keys > 0 {
        tracing::info!(
            added_top_level = report.added_top_level,
            injected_path_keys = report.injected_path_keys,
            "启动补全配置：补齐 {} 个缺失顶层键、注入 {} 个运行期路径键（随 state 首次提交写盘）",
            report.added_top_level,
            report.injected_path_keys
        );
    }
    // ---- **2.1.20（A-07 修复：`config.json.rules` 被静默忽略）** ----
    //
    // 权威来源（`subscribe.rs::local_rules_with_drops`）是**独立规则文件**：
    // 只要 `rules_local.json` **存在**（控制台保存过一次就会有它），就**只**用它，
    // `config.json` 里的 `rules` 只作为"文件缺失时的兜底"。于是：
    //   * 用户手工编辑/恢复 `config.json` 的 `rules` → **完全不生效**，**且没有任何 WARN**；
    //   * 而 `GET /api/config` **照常回显**那份 `rules`，控制台「分流规则」卡片还显示着它们
    //     ⇒ 用户看到"规则在配置里、页面也在显示"，实际引擎里一条都没有（审计 A-07 实测）。
    //
    // 修法（选审计建议的 (b) + (c)）：启动时**对比两侧**，不一致就打**显著 WARN**，
    // 并**明确**写出"哪一侧是权威、如何让 config.json 生效"。不改数据（不做隐式合并：
    // 合并会引入"删除规则删不掉"的语义陷阱，属 2.1.21 的取舍）。
    warn_if_config_rules_are_shadowed(cfg);
    // ---- **2.2.0（能力 1）：`cache_policy` 不再做启动期静默归一** ----
    // 旧实现把 `tinylfu`/`partitioned` 就地改成 `s3fifo` 并继续启动。2.2.0 只提供
    // S3-FIFO，且**拒绝**（而不是静默替换）其它取值：静默换引擎会改变容量/命中率
    // 语义。迁移入口是显式命令 `ebpdns migrate-config`（它会把该键写成 `s3fifo`）。
    // ---- **2.1.16（修复项 6）**：schema 版本迁移 ----
    // 在"补默认键"之后做：老配置（无 `config_version`）补齐后仍须把版本**显式**
    // 写成当前值，迁移记录按行打到日志，便于审计"这台机器的配置是什么时候被升格的"。
    let (from, steps) = migrate_schema(cfg);
    for s in &steps {
        tracing::info!(from = from, to = CURRENT_CONFIG_VERSION, "配置迁移: {s}");
    }
    report.schema_migrated = from < CURRENT_CONFIG_VERSION;
    // **2.3.4（P3-01）**：把"越界整数夹取"纳入同一次变更检测 —— 2.3.3 之前它在
    // `migrate_cfg` 之后、备份之后执行，于是夹取结果会被 state 首次提交写盘却**没有备份**，
    // 日志还写着"磁盘文件保持原样"（实测已改）。现在：夹取发生在备份**之前**，
    // 只要夹取过就 `changed=true` ⇒ 先备份原文件再允许持久化。
    let clamped = clamp_out_of_range_config(cfg);
    report.clamped = clamped.len();
    if report.clamped > 0 {
        tracing::info!(
            clamped = report.clamped,
            "启动期夹取越界整数 {} 个 ⇒ 纳入 `changed`（写盘前先备份原文件）",
            report.clamped
        );
    }
    // **2.3.3（P3-03）**：`changed` 是写前备份的**唯一**判据 —— schema 迁移、默认键补齐、
    // `api.trusted_proxies` 补齐、`host:port` 归一、运行期路径键注入、越界夹取，任一发生即算变更。
    report.changed = report.schema_migrated
        || report.added_top_level > 0
        || report.injected_path_keys > 0
        || !steps.is_empty()
        || report.clamped > 0;
    report.from = from;
    report.steps = steps;
    report
}

/// **2.3.4（P3-01）**：把显式 CLI 覆盖并入启动变更报告（`changed` / 计数 / 步骤）。
///
/// CLI 覆盖是**显式**操作，但 state 首次提交同样会把它写进 `config.json` ⇒ 与启动迁移
/// 一样必须"先备份再写盘"。只有在取值**确实变化**时才计入（`apply_cli_overrides`
/// 只在差异时返回步骤），否则每次带同样参数重启都会误报变更、重复备份。
fn merge_cli_overrides(report: &mut StartupMigration, steps: Vec<String>) {
    if steps.is_empty() {
        return;
    }
    for s in &steps {
        tracing::info!("启动 CLI 覆盖（随 state 首次提交写盘；写盘前已备份原文件）: {s}");
    }
    report.cli_overrides = steps.len();
    report.changed = true;
    report.steps.splice(0..0, steps);
}

/// **2.3.2（P3-01）/ 2.3.3（P3-03）**：启动自动迁移/归一的**写前备份** + 文案统一。
///
/// 2.3.1 的 WARN/README 写"本版本不会自动改写磁盘配置"，但实测启动后 state 的首次提交
/// （`writer=subscribe:refresh`）会把**内存里的迁移结果**重写进 `config.json`（无 `.bak`）
/// —— 文案与行为矛盾。2.3.2 选择统一为"**启动会持久化迁移，且写盘前先备份**"：
///
/// * 判据（**2.3.3 起与版本完全解耦**）：[`StartupMigration::changed`] —— 只要本次启动做了
///   **任何**内存改写（schema 迁移、默认顶层键补齐、`api.trusted_proxies` 补齐、
///   `host:port` 归一、运行期路径键注入）就备份；"已是 v4 但残留旧形态"同样覆盖；
/// * 位置：在 `state/` 打开与任何写者启动**之前**调用 —— 保证备份一定早于 state 提交；
/// * 命名：`config.json.bak.v{from|v4}-{unix_ts}`（`from < CURRENT_CONFIG_VERSION` 用原
///   版本号，否则用 `v4`；与 `migrate-config` 的 `.bak.<ts>` 区分）；
/// * **一次**：同一份待迁移内容已存在**逐字节相同**的备份 ⇒ 跳过（`state_persist=false`
///   等"配置不会落盘"的重启场景不会每次启动都刷一份新备份）；
/// * 失败：**fail-closed**（备份失败 ⇒ 拒绝启动），否则"持久化迁移但无备份"的承诺不成立。
fn backup_config_before_startup_migration(cfg_path: Option<&Path>, report: &StartupMigration) {
    if !report.changed {
        return;
    }
    let Some(p) = cfg_path.filter(|p| p.is_file()) else {
        // 首启（无配置文件）：迁移只写新文件，没有"原文件"可备份。
        tracing::warn!(
            from = report.from,
            to = CURRENT_CONFIG_VERSION,
            "启动检测到配置归一/迁移：无现有配置文件（首启），迁移结果会在首次 state 提交时写入新文件"
        );
        return;
    };
    let label = if report.schema_migrated {
        format!("v{}", report.from)
    } else {
        "v4".to_string()
    };
    match find_identical_startup_backup(p, &label) {
        Ok(Some(existing)) => {
            tracing::info!(
                from = report.from,
                backup = %existing.display(),
                "启动归一/迁移：已存在与当前配置**逐字节相同**的备份 ⇒ 跳过重复备份（一次迁移只备份一次）"
            );
            return;
        }
        Ok(None) => {}
        Err(e) => {
            // **2.3.6（P2-04/P3-01）**：收窄只是尽力而为 —— 失败不得拒绝启动
            // （否则 root-owned 备份 + 不可写目录会变成 systemd 2 s 级重启循环）。
            tracing::warn!(
                config = %p.display(),
                error = %e,
                "启动备份的权限校验/收窄失败：只 WARN，继续按“新建备份”路径处理"
            );
        }
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // **2.3.8（P3-05）**：基名里的配置名做有界派生（超长名也能建备份，且识别器认得）。
    let bak_base = backup_bak_base(p, &label);
    match create_unique_startup_backup(p, &bak_base, ts) {
        Ok(bak) => {
            tracing::warn!(
                from = report.from,
                to = CURRENT_CONFIG_VERSION,
                changed = report.changed,
                steps = report.steps.len(),
                added_top_level = report.added_top_level,
                injected_path_keys = report.injected_path_keys,
                clamped = report.clamped,
                cli_overrides = report.cli_overrides,
                backup = %bak.display(),
                "启动检测到配置归一/迁移：结果会在 state 首次提交（writer=subscribe:refresh）时\
                 **持久化到 config.json**；写盘前已把原文件备份到 {}（`启动会持久化迁移并备份`）",
                bak.display()
            );
        }
        Err(e) => {
            tracing::error!(
                config = %p.display(),
                base = %bak_base.display(),
                error = %e,
                "启动迁移的写前备份失败：拒绝启动，避免持久化迁移却无备份可回滚"
            );
            eprintln!(
                "ERROR: 启动迁移备份失败（{} → {}-<ts>）：{e}\n\
                 处理：① 修好配置目录写权限后重启；或 ② 先手工备份/运行 \
                 `ebpdns migrate-config --config {} --state-dir <专用目录>` 完成持久化迁移",
                p.display(),
                bak_base.display(),
                p.display()
            );
            std::process::exit(2);
        }
    }
}

/// **2.3.4（P3-04）/ 2.3.5（P3-01）/ 2.3.6（P3-01）**：独占创建启动备份文件（`O_EXCL`），同秒冲突时追加序号重试。
///
/// 2.3.3 的文件名只到秒（`config.json.bak.{label}-{ts}`），同一秒内两次**内容不同**的启动
/// 会 `fs::copy` 到同一个名字 ⇒ 后一份覆盖前一份，丢掉更早的可回滚点。现在：
/// * `create_new(true)` 即 `O_EXCL` —— 只有内核保证"名字不曾存在"时才会成功，不会覆盖；
/// * 冲突时依次尝试 `-{ts}-1`、`-{ts}-2`…（与纳秒/PID 方案相比不依赖时钟精度）；
/// * 内容一次读出后写入新文件，**创建时就用窄权限**（`OpenOptionsExt::mode`，见
///   [`startup_backup_mode`]）⇒ 不存在"先按默认 0644 建文件、写完再 chmod"的可读窗口；
/// * `set_permissions` 失败 **fail-closed**（2.3.4 用 `let _` 吞掉 ⇒ 备份可能永久 0644）；
/// * 写完 `sync_all` 后对**父目录** `fsync`（目录项落盘）。**2.3.6 起目录 fsync 失败只
///   WARN**：目录项是否持久化只影响"崩溃后备份还在不在"，而 2.3.5 的 fail-closed 会在
///   FUSE/NFS/只读配置目录上把"文件系统不支持"放大成 systemd 2 s 级重启风暴（可用性）。
fn create_unique_startup_backup(src: &Path, bak_base: &Path, ts: u64) -> std::io::Result<PathBuf> {
    let data = std::fs::read(src)?;
    // 先算目标权限：读不到源文件权限 ⇒ 直接失败，绝不退回默认权限建文件。
    let mode = startup_backup_mode(src)?;
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..1000u32 {
        // **2.4.0（P2-01）**：按 `OsStr` 追加后缀（不再 `format!(&str)`）—— 目录部分与文件名
        // 的原始字节都保持不变，非 UTF-8 路径不会再被 `display()` 的 U+FFFD 替换掉。
        let mut os = bak_base.as_os_str().to_os_string();
        if attempt == 0 {
            os.push(format!("-{ts}"));
        } else {
            os.push(format!("-{ts}-{attempt}"));
        }
        let name = PathBuf::from(os);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&name)
        {
            Ok(mut f) => {
                use std::io::Write;
                let written = f.write_all(&data).and_then(|_| f.sync_all());
                if let Err(e) = written {
                    drop(f);
                    let _ = std::fs::remove_file(&name);
                    return Err(e);
                }
                // **2.3.5（P3-01）**：umask 只会更窄；这里统一到目标权限（绝不宽于源/0640）。
                // 任何一步失败都必须删除半成品并返回 Err —— 绝不留一份权限未知的 token 备份。
                //
                // **2.3.7（P3-03）**：chmod 走**仍打开着的 fd**（`File::set_permissions`），
                // 不再先 close 再按路径 `set_permissions` —— 后者在 close 与 chmod 之间
                // 可被换成符号链接，把权限改到目录外（2.3.6 的 TOCTOU）。
                if let Err(e) = set_open_permissions(&f, mode) {
                    drop(f);
                    let _ = std::fs::remove_file(&name);
                    return Err(e);
                }
                drop(f);
                if let Err(e) = sync_parent_dir(&name) {
                    tracing::warn!(
                        backup = %name.display(),
                        error = %e,
                        "启动备份已写盘，但父目录 fsync 失败：崩溃后目录项可能丢失（只 WARN，继续启动；不制造重启循环）"
                    );
                }
                return Ok(name);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "备份文件名冲突重试 1000 次仍失败",
        )
    }))
}

/// **2.3.5（P3-01）**：启动备份的目标权限 —— **不宽于源文件，且不宽于 `0640`**。
///
/// 备份内容包含 `api.token`，磁盘权限是唯一防线（2.3.4 用默认 0666&umask 创建，
/// 通常得到 0644，且 `chmod` 失败被 `let _` 忽略）。规则：
/// * 源 `0640` 及更宽（`0644` / `0666`…）⇒ 收窄到 `0640`（组只读，others 全禁）；
/// * 源 `0600` / `0400` ⇒ owner `rw` 兜底（`0600`），不复制组/other 位；
/// * 组写/组执行位一律不复制（备份不需要）。
fn startup_backup_mode(src: &Path) -> std::io::Result<u32> {
    let src_mode = std::fs::metadata(src)?.permissions().mode() & 0o777;
    Ok((src_mode & 0o640) | 0o600)
}

/// **2.3.5（P3-01）/ 2.3.7（P3-03）**：把**已打开文件**的权限精确收到目标值。
///
/// 2.3.5 的 `set_permissions(path)` 在 `close` 之后按路径 chmod：配置目录若可被同 uid
/// 的其它进程写，`close → chmod` 之间换入符号链接就会改到目录外（TOCTOU）。2.3.7 改为
/// `File::set_permissions`（fd 级 `fchmod`），文件描述符绑定的是**我们刚创建的那个 inode**。
/// 失败 = fail-closed（调用方删除半成品并返回 Err），**不得**忽略（2.3.4 的 `let _` 缺陷）。
fn set_open_permissions(f: &std::fs::File, mode: u32) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::test_hooks::fail_set_permissions() {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// **2.3.7（P3-02）**：按路径把权限改到 `mode`，但**不跟随符号链接**（fd 级 `fchmod`）。
///
/// 用于隔离文件收 0600：2.3.6 用 `std::fs::set_permissions(&dest)`，在 lstat 之后被换成
/// 符号链接时会把权限改到链接目标上。这里 `O_NOFOLLOW` 打开 + `fstat` 必须是普通文件，
/// 再 `fchmod`；符号链接/ FIFO / 设备一律返回错误（调用方只 WARN，目录 0700 兜底）。
fn set_mode_no_follow(path: &Path, mode: u32) -> std::io::Result<()> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        return Err(std::io::Error::other(
            "不是普通文件（符号链接/FIFO/设备/目录），拒绝按路径改权限",
        ));
    }
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// **2.3.7（P3-02）**：按路径把**目录**权限改到 `mode`，不跟随符号链接（fd 级 `fchmod`）。
///
/// `O_DIRECTORY|O_NOFOLLOW` 保证打开的是真实目录而不是符号链接；`fstat` 再确认一次。
fn set_dir_mode_no_follow(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::test_hooks::fail_dir_mode_no_follow() {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let md = f.metadata()?;
    if !md.file_type().is_dir() {
        return Err(std::io::Error::other(
            "不是目录（符号链接/普通文件），拒绝按路径改权限",
        ));
    }
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// **2.3.5（P3-01）**：对目录本身 `fsync`（目录项落盘）。
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let d = std::fs::File::open(dir)?;
    d.sync_all()
}

/// **2.3.5（P3-01）/ 2.3.6（P3-01）**：对路径的**父目录** `fsync`（目录项落盘）。
///
/// 只对文件 `sync_all` 不代表目录项已落盘：崩溃后可能"state 已把迁移结果写进
/// `config.json`，而备份目录项丢失"。
///
/// 失败策略（2.3.6）：
/// * 目录 fsync **不受支持**（EINVAL=22 / ENOSYS=38 / ENOTSUP=EOPNOTSUPP=95）⇒ WARN 后继续；
///   **2.3.5 的白名单里多了一个 45** —— 那是 macOS 的 ENOTSUP，在 Linux 上是已废弃的
///   `EL2NSYNC`（目录 fsync 不会返回它），2.3.6 删除；
/// * 其它错误（EACCES/EROFS…）⇒ 由调用方按**可用性策略** WARN 后继续（见
///   [`sync_parent_dir_best_effort`]），**不得**因此拒绝启动。
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::test_hooks::fail_dir_fsync() {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "备份路径没有父目录（无法 fsync 目录项）",
        )
    })?;
    // 纯文件名（--config config.json）时 parent() 是空路径，按当前目录 . 处理。
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    match sync_dir(parent) {
        Ok(()) => Ok(()),
        Err(e) if is_unsupported_dir_fsync(&e) => {
            tracing::warn!(
                parent = %parent.display(),
                error = %e,
                "目录 fsync 不受当前文件系统支持：跳过目录项持久化（备份文件内容已 sync）"
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// **2.3.6（P3-01）**：目录 fsync 失败=**只影响持久化**，绝不阻塞启动。
///
/// 返回 `true` = 已 fsync；`false` = 失败（已 WARN，调用方计入计数）。
fn sync_parent_dir_best_effort(path: &Path) -> bool {
    match sync_parent_dir(path) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "父目录 fsync 失败：已完成的 chmod/隔离在崩溃后可能未持久化（只 WARN，继续启动）"
            );
            false
        }
    }
}

/// **2.3.6（P3-01）**：目录 fsync 的"文件系统不支持"错误集合；这些错误不应拒绝启动。
///
/// Linux 映射：22=EINVAL、38=ENOSYS、95=ENOTSUP=EOPNOTSUPP。**不含 45**
/// （macOS 的 ENOTSUP；Linux 上 45 是废弃的 EL2NSYNC，目录 fsync 不会返回）。
fn is_unsupported_dir_fsync(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::ENOTSUP)
    )
}

/// **2.3.7（P1-01）**：**当前配置文件**参与"同内容备份"判据时的防御性读取上限。
///
/// 2.3.6 把备份侧的 4 MiB 上限**同时**用在了当前配置上：配置 > 4 MiB（内联规则/大数组）
/// 时 `find_identical_startup_backup` 恒返回 `None`，只要 `changed=true`（`state_persist=false`、
/// 只读配置目录、CLI 覆盖…）每次启动都新增一份完整备份 —— 相对 2.3.5 的无上限读取是回归。
/// 配置在 `load_config` 阶段本来就整份读入内存；这里只保留一个远高于任何合法配置的
/// 防御性上限（64 MiB），超过它才跳过去重（见 README「风险」）。
const STARTUP_CONFIG_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// **2.3.6（P2-01/P2-03/P2-04/P2-05/P3）**：一次启动清理的计数（用于 WARN 汇总，不再 exit）。
#[derive(Debug, Default, Clone, Copy)]
struct BackupHardenStats {
    /// 成功就地收窄的份数。
    hardened: usize,
    /// 无法 chmod（root-owned/只读）但成功移入 0700 隔离目录的份数。
    quarantined: usize,
    /// 符号链接（不跟随）。
    skipped_symlink: usize,
    /// FIFO / 设备 / 目录（非普通文件）。
    skipped_non_regular: usize,
    /// 硬链接（`nlink > 1`，chmod 会穿透到目录外）。
    skipped_hardlink: usize,
    /// 收窄/隔离都失败（保留原状，继续启动）。
    failed: usize,
    /// 目录 fsync 失败次数。
    fsync_failed: usize,
    /// 因另一个实例持有清理锁而整体跳过的目录数。
    busy: usize,
    /// **2.3.8（P2-01）**：修复了"回退路径（`hard_link`+`unlink`）崩溃残留"的份数
    /// （原路径与 `.backup-quarantine/` 内同 inode 的链接 ⇒ 完成迁移）。
    repaired_moves: usize,
    /// **2.3.8（P3-03）/ 2.3.9（P3-01）**：隔离目录最终权限不达 0700 ⇒ 拒绝移入（或拒绝
    /// 据其完成 P2-01 的 move）的份数（不再制造"已隔离"的错觉）。
    quarantine_insecure: usize,
}

impl BackupHardenStats {
    /// 是否发生了任何需要告警的事情（用于决定是否打汇总 WARN）。
    fn touched(&self) -> bool {
        self.hardened
            + self.quarantined
            + self.skipped_symlink
            + self.skipped_non_regular
            + self.skipped_hardlink
            + self.failed
            + self.fsync_failed
            + self.busy
            + self.repaired_moves
            + self.quarantine_insecure
            > 0
    }
}

/// **2.3.6（P2-03）/ 2.3.7（P3-01）**：判断 `candidate` 是否是**产品自己创建的启动备份名**
/// （严格匹配）。
///
/// 2.3.5 只用前缀 `"{cfg}.bak."`，于是 `config.json.bak.evil` 这类用户文件也会被 chmod /
/// 移走（P2-03）。2.3.6 只接受两种**产品实际写过**的形态：
///
/// 1. `{cfg}.bak.v<label>-<ts>` / `{cfg}.bak.v<label>-<ts>-<seq>` ——
///    [`create_unique_startup_backup`]（label 形如 `v3` / `v4`，ts/seq 全数字）；
/// 2. `{cfg}.bak.<ts>` —— `migrate-config` 子命令的写前备份（**纯数字，没有 `-<seq>`**）。
///
/// **2.3.7（P3-01）**：2.3.6 的第二种形态误用了 `is_timestamp_suffix`，把
/// `config.json.bak.20240101-1` 这类**用户自建**备份也当成产品备份收窄/隔离；现在
/// 只有纯 `<ts>` 才算产品。
///
/// 任意其它后缀（`.bak.evil`、`.bak.v4-abc`、`.bak.v4-1.bak`、`.bak.20240101-1`、
/// `.bakx`…）一律**不碰**。
///
/// **2.3.8（P3-05/P3-09）**：
/// * 同时接受**原配置名**与**有界派生名**（[`backup_cfg_name`]）两种前缀 ⇒ 超长名的旧备份
///   仍会被清理，新备份一定认得回来；
/// * `label` 上限放宽到 **10 位**（`u32` 的十进制最大位数）—— 与创建侧
///   `format!("v{}", from)` 的实际取值域一致，避免"创建得出、识别不了"。
fn is_product_startup_backup_name(cfg_name: &OsStr, candidate: &OsStr) -> bool {
    let bounded = backup_cfg_name_os(cfg_name);
    if is_product_startup_backup_name_with_base(&bounded, candidate) {
        return true;
    }
    bounded.as_os_str() != cfg_name && is_product_startup_backup_name_with_base(cfg_name, candidate)
}

/// **2.4.2（P2-01）**：`OsStr` 口径的"有界派生名"。
///
/// UTF-8 名继续走 [`backup_cfg_name`]（字符边界安全，与 2.4.1 逐字节一致）；非 UTF-8 名走
/// [`bounded_os_name`]（按字节截断 + FNV）。2.4.1 之前非 UTF-8 名在识别/去重/清理三处
/// 都因 `to_str()` 失败被**整条跳过**。
fn backup_cfg_name_os(name: &OsStr) -> OsString {
    match name.to_str() {
        Some(s) => OsString::from(backup_cfg_name(s)),
        None => bounded_os_name(name),
    }
}

fn is_product_startup_backup_name_with_base(base: &OsStr, candidate: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Some(rest) = candidate.as_bytes().strip_prefix(base.as_bytes()) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(b".bak.") else {
        return false;
    };
    // 产品备份名的后缀一律是 ASCII（`v<label>-<ts>[-<seq>]` 或纯 `<ts>`）；含非 UTF-8 字节的
    // 后缀不可能是产品创建的名字 ⇒ 继续严格拒绝（与 2.4.1 的匹配口径一致）。
    let Ok(rest) = std::str::from_utf8(rest) else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    match rest.strip_prefix('v') {
        Some(v) => {
            // v<label>-<ts>[-<seq>]
            let Some((label, rest)) = split_ascii_digits(v) else {
                return false;
            };
            if label.len() > 10 {
                return false;
            }
            let Some(rest) = rest.strip_prefix('-') else {
                return false;
            };
            is_timestamp_suffix(rest)
        }
        // migrate-config 的 `.bak.<ts>`：只有纯数字时间戳，**没有** `-<seq>`。
        None => {
            let Some((ts, rest)) = split_ascii_digits(rest) else {
                return false;
            };
            ts.len() <= 20 && rest.is_empty()
        }
    }
}

/// `<ts>` 或 `<ts>-<seq>`（两者都是 1..=20 位 ASCII 数字）。
fn is_timestamp_suffix(s: &str) -> bool {
    let Some((ts, rest)) = split_ascii_digits(s) else {
        return false;
    };
    if ts.len() > 20 {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some(seq) = rest.strip_prefix('-') else {
        return false;
    };
    let Some((seq, rest)) = split_ascii_digits(seq) else {
        return false;
    };
    seq.len() <= 20 && rest.is_empty()
}

/// 取开头的连续 ASCII 数字，返回 `(数字前缀, 余下部分)`；没有数字前缀 ⇒ `None`。
fn split_ascii_digits(s: &str) -> Option<(&str, &str)> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return None;
    }
    Some((&s[..n], &s[n..]))
}

/// **2.3.6（P2-05）/ 2.3.7（P1-01/P2-03）**：只把**普通文件**读进内存，且限制大小；
/// 绝不打开 FIFO/设备/符号链接。
///
/// 2.3.5 的 `find_identical_startup_backup` 直接 `std::fs::read(p)`：目录里的 FIFO 会让
/// 启动**永久挂起**（P2-05），指向 `/dev/zero` 的符号链接可无界读取。现在：
/// * `O_NONBLOCK` ⇒ 即使路径在 stat 与 open 之间被换成 FIFO，open 也不会阻塞；
/// * `O_NOFOLLOW`（备份侧）⇒ 不跟随符号链接；
/// * open 之后用 `fstat` 判 `is_file()`（TOCTOU 安全）、按需 `nlink == 1`、大小 ≤ `max_bytes`；
/// * 读取用 `take(上限+1)` 兜底，超限即放弃。
///
/// **2.3.7（P1-01/P2-03）**：2.3.6 把备份的 4 MiB/`nlink==1` 限制**也套在“当前配置文件”上**：
/// * 配置 > 4 MiB ⇒ 去重恒失败，每次启动新增一份备份（相对 2.3.5 回归）；
/// * 配置被硬链接（`nlink>1`，config 管理很常见）⇒ 同样失去去重。
///
/// 现在把上限与 `nlink` 判据变成**按调用点选择**：读配置时不看 `nlink`、用
/// [`STARTUP_CONFIG_MAX_BYTES`]；读备份时按“当前配置长度自适应”并继续拒绝 `nlink>1`
/// （硬链接备份会被 harden 跳过，不能当作可回滚点）。
fn read_regular_bounded(
    path: &Path,
    nofollow: bool,
    max_bytes: u64,
    reject_multi_link: bool,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut flags = libc::O_NONBLOCK;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let md = f.metadata()?;
    if !md.file_type().is_file() || (reject_multi_link && md.nlink() > 1) || md.len() > max_bytes {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// **2.3.6（P2-05/P3-03）**：按**文件描述符**收窄权限（`fchmod`），不跟随路径。
#[derive(Debug)]
enum NarrowError {
    /// 系统调用失败（EPERM/EROFS/EACCES…）。
    Io(std::io::Error),
    /// 打开后 fstat 发现不是普通文件（FIFO/设备/目录）。
    NotRegular,
    /// `nlink > 1`：chmod 会穿透到同 inode 的其它路径（P3-03）。
    HardLink,
}

impl NarrowError {
    /// 稳定的可读文案（测试与日志共用）。
    fn text(&self) -> String {
        match self {
            NarrowError::Io(e) => e.to_string(),
            NarrowError::NotRegular => "不是普通文件（FIFO/设备/目录）".to_string(),
            NarrowError::HardLink => "硬链接（nlink > 1）".to_string(),
        }
    }
}

/// 打开 `path`（不跟随符号链接、不阻塞）→ `fstat` 校验 → `fchmod` 到 `want`。
///
/// 用 fd 而不是 `std::fs::set_permissions(path)`：后者在 stat 与 chmod 之间被换成符号链接
/// 时会把权限改到链接目标上（P3-03 的同一类 TOCTOU）。
///
/// **2.3.7（P2-01）**：不再按“4 MiB 上限”拒绝收窄 —— `fchmod` 不读内容，大小与权限
/// 无关；2.3.6 的 `TooLarge` 让 > 4 MiB 的旧备份**永远保持 world-readable**（正是本项
/// 要修的问题）。是否读取内容由调用方的 `read_regular_bounded` 单独把关。
///
/// **2.3.8（P2-01）**：`allow_multi_link` —— 仅当调用方**已证明**该 inode 的另一个链接就在
/// 本服务的 `.backup-quarantine/` 里（回退路径 `hard_link`+`unlink` 的崩溃残留）时才置
/// `true`：此时两个链接都属于我们，`fchmod` 不会穿透到"目录外别人的文件"。
fn narrow_backup_permissions(
    path: &Path,
    want: u32,
    allow_multi_link: bool,
) -> Result<(), NarrowError> {
    #[cfg(test)]
    if let Some(errno) = crate::test_hooks::fail_set_permissions_errno() {
        return Err(NarrowError::Io(std::io::Error::from_raw_os_error(errno)));
    }
    #[cfg(test)]
    if crate::test_hooks::fail_set_permissions() {
        return Err(NarrowError::Io(std::io::Error::from_raw_os_error(
            libc::EPERM,
        )));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(NarrowError::Io)?;
    let md = f.metadata().map_err(NarrowError::Io)?;
    if !md.file_type().is_file() {
        return Err(NarrowError::NotRegular);
    }
    if md.nlink() > 1 && !allow_multi_link {
        return Err(NarrowError::HardLink);
    }
    f.set_permissions(std::fs::Permissions::from_mode(want))
        .map_err(NarrowError::Io)
}

/// **2.3.6（P3-05）**：配置目录的并发清理锁（`flock(LOCK_EX|LOCK_NB)`）。
enum HardenLock {
    Held(std::fs::File),
    /// 另一个实例正持有锁 ⇒ 本实例跳过清理（不阻塞启动）。
    Busy,
    /// 文件系统不支持/无法打开目录 ⇒ 无锁继续（单实例部署无影响）。
    Unsupported(std::io::Error),
}

/// 对**配置目录本身**加独占、非阻塞 `flock`；句柄 drop 即释放。
fn acquire_harden_lock(dir: &Path) -> HardenLock {
    use std::os::unix::io::AsRawFd;
    let f = match std::fs::File::open(dir) {
        Ok(f) => f,
        Err(e) => return HardenLock::Unsupported(e),
    };
    // SAFETY: `f` 在本函数返回前一直存活（Held 变体持有它）；flock 只读 fd，不产生别名。
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return HardenLock::Held(f);
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EWOULDBLOCK) => HardenLock::Busy,
        _ => HardenLock::Unsupported(e),
    }
}

/// **2.3.6（P2-01）**：启动/热重载时**无条件**清理**全部严格匹配的产品旧备份**。
///
/// 2.3.5 的缺陷（P2-01）：只在 `report.changed` 时调用、只处理 `find_identical` 选中的
/// **一份**同内容备份、只匹配 `v4`/`v3` 前缀，且旧 label / 无 changed 的机器上旧备份
/// （常含 `api.token`，2.3.4 默认 0644）永远不被收窄。
///
/// 2.3.6 的口径：
/// * **不看 changed / label / 内容**，每次启动（以及 state 回退后的重读路径）都扫描；
/// * 只处理**严格匹配**的产品备份名（见 [`is_product_startup_backup_name`]）；
/// * **全部**过宽文件逐份处理（同内容多份也都处理）；
/// * 符号链接/硬链接/FIFO/设备/超限文件跳过并 WARN（P2-05/P3-03）；
/// * root-owned（chmod EPERM）→ 尽力移入 `0700` 隔离目录；隔离不可行 ⇒ **保留原状 + WARN +
///   计数**，服务继续启动（P2-04：绝不 exit 2 制造重启循环）；
/// * chmod 后对父目录 `fsync`；失败只 WARN（P3-01）；
/// * 整个目录的处理由 `flock` 串行化；拿不到锁说明另一实例在做 ⇒ 跳过（P3-05）。
///
/// 返回值只用于测试与汇总日志 —— 本函数**不会**返回致命错误。
fn harden_startup_backup_permissions(cfg_path: Option<&Path>) -> BackupHardenStats {
    let mut stats = BackupHardenStats::default();
    let Some(cfg_path) = cfg_path else {
        return stats;
    };
    // 目标目录集合：配置路径所在目录 + （若配置是符号链接）解析后的真实目录（P3-06）。
    let mut targets: Vec<(PathBuf, OsString)> = Vec::new();
    add_harden_target(&mut targets, cfg_path);
    if let Ok(real) = std::fs::canonicalize(cfg_path) {
        if real != cfg_path {
            add_harden_target(&mut targets, &real);
        }
    }
    for (dir, cfg_name) in targets {
        harden_one_dir(&dir, &cfg_name, &mut stats);
    }
    if stats.touched() {
        tracing::warn!(
            hardened = stats.hardened,
            quarantined = stats.quarantined,
            skipped_symlink = stats.skipped_symlink,
            skipped_non_regular = stats.skipped_non_regular,
            skipped_hardlink = stats.skipped_hardlink,
            failed = stats.failed,
            fsync_failed = stats.fsync_failed,
            busy = stats.busy,
            repaired_moves = stats.repaired_moves,
            quarantine_insecure = stats.quarantine_insecure,
            "启动旧备份权限清理完成（严格匹配的产品备份全部纳入；失败只 WARN，不阻塞启动）"
        );
    }
    stats
}

/// 记录一个 `(目录, 配置文件名)` 目标；目录取 `pwd -P` 语义并去重。
///
/// **2.4.2（P2-01）**：文件名按 `OsString`（**原始字节**）保存。2.3.8–2.4.1 在这里要求
/// `to_str()`，非 UTF-8 文件名直接 return ⇒ 该目录的旧备份**整条不清理**（只留一条 WARN）：
/// 含 token 且权限宽于 0640 的 `.bak.*` 会一直保持宽权限。
fn add_harden_target(targets: &mut Vec<(PathBuf, OsString)>, cfg_path: &Path) {
    let Some(name) = cfg_path.file_name() else {
        return;
    };
    let dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let key = (dir, name.to_os_string());
    if !targets.contains(&key) {
        targets.push(key);
    }
}

/// 单个目录的清理（见 [`harden_startup_backup_permissions`]）。
fn harden_one_dir(dir: &Path, cfg_name: &OsStr, stats: &mut BackupHardenStats) {
    if !dir.is_dir() {
        // 首启：目录还不存在 ⇒ 没有旧备份可清理（不告警）。
        return;
    }
    let cfg_path = dir.join(cfg_name);
    let want = if cfg_path.is_file() {
        match startup_backup_mode(&cfg_path) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    config = %cfg_path.display(),
                    error = %e,
                    "读不到配置文件权限：旧备份按 0640 收窄"
                );
                0o640
            }
        }
    } else {
        // 配置缺失/不是普通文件（P3-06）：仍扫描父目录，按 0640 收窄。
        0o640
    };
    let _lock = match acquire_harden_lock(dir) {
        HardenLock::Held(f) => Some(f),
        HardenLock::Busy => {
            stats.busy += 1;
            tracing::warn!(
                dir = %dir.display(),
                "另一个实例正在清理启动备份：本实例跳过（不阻塞启动）"
            );
            return;
        }
        HardenLock::Unsupported(e) => {
            tracing::warn!(
                dir = %dir.display(),
                error = %e,
                "无法对配置目录加锁：以无锁方式继续清理（单实例部署通常无影响）"
            );
            None
        }
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            stats.failed += 1;
            tracing::warn!(
                dir = %dir.display(),
                error = %e,
                "配置目录不可读：跳过旧备份权限清理（备份可能仍过宽）；\
                 建议目录 0750 且 owner=服务用户，或手工清理 config.json.bak.v*-*"
            );
            return;
        }
    };
    // **2.3.9（P3-06）**：隔离目录**每个配置目录只扫描一次**（2.3.8 是每份 `nlink>1` 备份
    // 都 `read_dir` 一遍；隔离目录只增不减 ⇒ O(备份数 × 目录项数)）。
    //
    // **2.4.0（P3-02）**：扫描前先尝试把已存在但权限宽于 0700 的隔离目录按 fd 收窄到 0700
    // —— 与 `quarantine_startup_backup` 同口径。2.3.9 的修复路径只判"目录是否 0700"却从不
    // 尝试收窄：服务自己拥有的 0755 目录会永远被判 insecure，崩溃残留只能就地收窄、无法
    // 完成 move（残留两份链接 + 每次都打印"请 root chmod"）。收窄失败（root-owned/只读）
    // ⇒ 索引仍判 insecure，按 P3-01 口径就地收窄，不删除原路径。
    let qdir = dir.join(".backup-quarantine");
    if let Ok(md) = std::fs::symlink_metadata(&qdir) {
        if md.file_type().is_dir() && md.permissions().mode() & 0o077 != 0 {
            if let Err(e) = set_dir_mode_no_follow(&qdir, 0o700) {
                tracing::warn!(
                    quarantine = %qdir.display(),
                    error = %e,
                    "隔离目录权限宽于 0700 且无法收窄：崩溃残留将就地收窄（不完成 move）"
                );
            }
        }
    }
    let qidx = build_quarantine_index(dir);
    let mut changed = false;
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        let Some(name) = path.file_name() else {
            continue;
        };
        if name == cfg_name || !is_product_startup_backup_name(cfg_name, name) {
            continue;
        }
        if harden_one_backup(&path, want, stats, &qidx) {
            changed = true;
        }
    }
    if changed && !sync_parent_dir_best_effort(dir) {
        stats.fsync_failed += 1;
    }
}

/// **2.3.8（P2-01）/ 2.3.9（P3-01/P3-06）**：`.backup-quarantine/` 的**一次性**索引。
///
/// * 2.3.8 每遇到一份 `nlink>1` 备份就 `read_dir` 整个隔离目录（隔离目录只增不减 ⇒
///   O(备份数 × 目录项数)）；2.3.9 每个配置目录只扫描一次（P3-06）。
/// * 2.3.9 同时记录隔离目录**是否仍满足**"非符号链接 + 0700"：P3-03 已规定"不达标目录
///   不得接收文件"，P2-01 的"完成被打断的 move"同样不得把**唯一**副本留在不达标目录里
///   —— 否则日志里"目录 0700 保护"的说法与实测不符（P3-01）。
struct QuarantineIndex {
    /// 目录存在、是**真实目录**（非符号链接）⇒ 才允许据此完成 move。
    usable: bool,
    /// 目录权限已无组/其他位（0700 级）⇒ 才允许把副本留作唯一副本。
    secure: bool,
    /// `(dev, ino) -> 目录内第一条同 inode 的普通文件`。
    by_inode: HashMap<(u64, u64), PathBuf>,
}

fn build_quarantine_index(dir: &Path) -> QuarantineIndex {
    use std::os::unix::fs::MetadataExt;
    let mut idx = QuarantineIndex {
        usable: false,
        secure: false,
        by_inode: HashMap::new(),
    };
    let qdir = dir.join(".backup-quarantine");
    let Ok(qmd) = std::fs::symlink_metadata(&qdir) else {
        return idx;
    };
    if qmd.file_type().is_symlink() || !qmd.file_type().is_dir() {
        return idx;
    }
    idx.usable = true;
    idx.secure = qmd.permissions().mode() & 0o077 == 0;
    let Ok(entries) = std::fs::read_dir(&qdir) else {
        return idx;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let Ok(m) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if m.file_type().is_file() {
            idx.by_inode
                .entry((m.dev(), m.ino()))
                .or_insert_with(|| entry.path());
        }
    }
    idx
}

impl QuarantineIndex {
    /// 该 inode 在隔离目录里的另一条链接（目录不可用时返回 `None`）。
    fn link_for(&self, md: &std::fs::Metadata) -> Option<&Path> {
        use std::os::unix::fs::MetadataExt;
        if !self.usable {
            return None;
        }
        self.by_inode
            .get(&(md.dev(), md.ino()))
            .map(PathBuf::as_path)
    }
}

/// 处理单份旧备份；返回 `true` = 本次确实收窄或隔离了它（需要 fsync 目录）。
fn harden_one_backup(
    path: &Path,
    want: u32,
    stats: &mut BackupHardenStats,
    qidx: &QuarantineIndex,
) -> bool {
    let md = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 已被其它实例处理 ⇒ 视为完成（P3-05）。
            return false;
        }
        Err(e) => {
            stats.failed += 1;
            tracing::warn!(backup = %path.display(), error = %e, "读不到旧备份元数据：跳过并继续启动");
            return false;
        }
    };
    if md.file_type().is_symlink() {
        stats.skipped_symlink += 1;
        tracing::warn!(
            backup = %path.display(),
            "旧备份是符号链接：跳过权限收窄（不修改链接目标）；请手工检查/删除"
        );
        return false;
    }
    if !md.file_type().is_file() {
        stats.skipped_non_regular += 1;
        tracing::warn!(
            backup = %path.display(),
            "旧备份不是普通文件（FIFO/设备/目录）：跳过且不读取内容；请手工检查/删除"
        );
        return false;
    }
    // **2.3.8（P2-01）/ 2.3.9（P3-01/P3-06）**：是否已确认"另一个链接就在本服务的隔离目录里"。
    let mut repaired_multi_link = false;
    if md.nlink() > 1 {
        // `nlink==2` + 隔离目录内有同 inode 链接 = 回退路径（hard_link+unlink）在两步之间
        // 崩溃留下的**我方**残留；其它形态（>2 个链接）仍按"用户硬链接"跳过（chmod 会穿透）。
        let repair_link = if md.nlink() == 2 {
            qidx.link_for(&md)
        } else {
            None
        };
        let Some(qlink) = repair_link else {
            stats.skipped_hardlink += 1;
            tracing::warn!(
                backup = %path.display(),
                nlink = md.nlink(),
                "旧备份是硬链接：chmod 会穿透到同 inode 的其它路径，跳过（P3-03）；请手工检查"
            );
            return false;
        };
        // **2.3.9（P3-01）**：完成 move 的前提是隔离目录**仍**达标（P3-03 的不变式）——
        // 不达标时把副本留作唯一副本会让日志里"0700 保护"变成假话；改为就地收窄两个链接。
        if !qidx.secure {
            stats.quarantine_insecure += 1;
            repaired_multi_link = true;
            tracing::warn!(
                backup = %path.display(),
                quarantine = %qlink.display(),
                "回退路径崩溃残留：隔离目录已不再满足 0700（组/其他仍有权限）⇒ **不**完成 \
                 move（不制造“已隔离”的错觉）；改为就地收窄两个链接；请 root chmod 0700 该目录"
            );
        } else {
            match std::fs::remove_file(path) {
                Ok(()) => {
                    // **2.3.9（P3-01）**：与正常隔离路径同口径，副本尽力收到 0600（第二道防线）。
                    // root-owned 文件由非 root 服务 chmod 会 EPERM ⇒ 只 WARN（仍有目录 0700）。
                    if let Err(e) = set_mode_no_follow(qlink, 0o600) {
                        tracing::warn!(
                            quarantine = %qlink.display(),
                            error = %e,
                            "崩溃残留已修复（原路径已移出），但隔离副本无法置为 0600（owner 非\
                             服务用户）；请手工 chmod 或删除（目录 0700 之外的第二道防线未生效）"
                        );
                    }
                    stats.repaired_moves += 1;
                    tracing::warn!(
                        backup = %path.display(),
                        nlink = md.nlink(),
                        "发现回退路径（hard_link+unlink）的崩溃残留：已删除原路径、完成隔离；\
                         只保留 `.backup-quarantine/` 内的副本（目录 0700 保护）"
                    );
                    return true;
                }
                Err(e) => {
                    repaired_multi_link = true;
                    tracing::warn!(
                        backup = %path.display(),
                        error = %e,
                        "回退路径崩溃残留：原路径无法删除（目录不可写）⇒ 退而就地收窄权限\
                         （两个链接都属于本服务，chmod 不会影响第三方文件）"
                    );
                }
            }
        }
    }
    // **2.3.7（P2-01）**：不再因“文件大于 4 MiB”跳过 —— fchmod 不读内容，大小与权限无关。
    // 2.3.6 的 oversize 跳过会让 > 4 MiB 的旧备份（含 api.token）永远保持 world-readable。
    let got = md.permissions().mode() & 0o777;
    if got & !want == 0 {
        return false;
    }
    tracing::warn!(
        backup = %path.display(),
        got = format!("{got:o}"),
        want = format!("{want:o}"),
        "旧启动备份权限宽于源文件/0640：收窄（备份可能含 API token）"
    );
    match narrow_backup_permissions(path, want, repaired_multi_link) {
        Ok(()) => {
            stats.hardened += 1;
            true
        }
        Err(NarrowError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // root-owned（服务用户无 CAP_FOWNER）⇒ 尽力移入 0700 隔离目录；
            // 隔离也不可行时保留原状继续启动（P2-04：绝不 exit 2）。
            match quarantine_startup_backup(path, stats) {
                Ok(q) => {
                    stats.quarantined += 1;
                    tracing::warn!(
                        backup = %path.display(),
                        quarantine = %q.display(),
                        "旧备份 chmod 被拒（owner 非服务用户）：已移入 0700 隔离目录；请手工清理"
                    );
                    true
                }
                Err(qe) => {
                    stats.failed += 1;
                    tracing::warn!(
                        backup = %path.display(),
                        chmod_error = %e,
                        quarantine_error = %qe,
                        "旧备份既不能收窄也不能隔离：**保留原状并继续启动**（可用性优先）；\
                         请以 root 手工 `chmod 0640` 或删除该 config.json.bak.v*-*（内容可能含 api.token）"
                    );
                    false
                }
            }
        }
        Err(NarrowError::Io(e))
            if matches!(
                e.raw_os_error(),
                Some(libc::EROFS) | Some(libc::ENOTSUP) | Some(libc::ENOSYS)
            ) =>
        {
            stats.failed += 1;
            tracing::warn!(
                backup = %path.display(),
                error = %e,
                "只读/不支持 chmod 的文件系统：跳过收窄并继续启动（P3-09）；\
                 若配置目录来自只读挂载，请确认该文件不会被更宽权限的进程读取"
            );
            false
        }
        Err(NarrowError::Io(e)) => {
            stats.failed += 1;
            tracing::warn!(
                backup = %path.display(),
                error = %e,
                "旧备份权限收窄失败：保留原状并继续启动（可用性优先）；请手工 chmod/删除"
            );
            false
        }
        Err(NarrowError::NotRegular) => {
            stats.skipped_non_regular += 1;
            tracing::warn!(
                backup = %path.display(),
                "旧备份在打开时已不是普通文件（并发替换）：跳过（不读取内容）"
            );
            false
        }
        Err(NarrowError::HardLink) => {
            stats.skipped_hardlink += 1;
            tracing::warn!(
                backup = %path.display(),
                "旧备份在打开时是硬链接（nlink > 1）：跳过（P3-03）"
            );
            false
        }
    }
}

/// **2.3.5（P2-01）/ 2.3.6（P2-04/P3-02/P3-07）**：把服务用户无法 chmod 的过宽旧备份
/// 原子移入配置目录下的 `.backup-quarantine/`（0700）。
///
/// **2.3.8（P3-02/P3-03）**：
/// * 目录创建与另一实例/运维预建**竞态**时 `EEXIST` 不再当失败（重新校验类型后复用）；
/// * 目录最终权限不达 0700（组/其他仍有权限）时**拒绝移入**并计数 —— 移进一个非 0700 的
///   目录并不能提升保护强度，却会让日志/运维误以为"已隔离"。
///
/// **2.4.3（P3-03）**：隔离副本名按 **`OsStr` 原始字节**派生（[`quarantine_file_name_os`]）
/// —— 非 UTF-8 名的 root-owned 宽备份在 chmod EPERM 时也能真正隔离（2.4.2 会因 `to_str()`
/// 失败返回 `InvalidInput` 而原地保留）。
fn quarantine_startup_backup(
    backup: &Path,
    stats: &mut BackupHardenStats,
) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    #[cfg(test)]
    if crate::test_hooks::fail_quarantine() {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    let dir = backup
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let qdir = dir.join(".backup-quarantine");
    match std::fs::symlink_metadata(&qdir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.file_type().is_dir() {
                return Err(std::io::Error::other(
                    "隔离路径 .backup-quarantine 已存在但不是普通目录（拒绝跟随符号链接）",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // **2.3.8（P3-02）**：测试钩子 —— 在 `lstat(NotFound)` 与 `create` 之间**插进**
            // 另一个实例的创建（真实竞态窗口），用来覆盖下面的 `EEXIST` 分支。
            #[cfg(test)]
            if crate::test_hooks::race_quarantine_dir() {
                let _ = std::fs::DirBuilder::new().mode(0o700).create(&qdir);
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&qdir) {
                Ok(()) => {}
                // **2.3.8（P3-02）**：`EEXIST` = 另一实例/运维刚建好 ⇒ 重新校验后复用。
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let md = std::fs::symlink_metadata(&qdir)?;
                    if md.file_type().is_symlink() || !md.file_type().is_dir() {
                        return Err(std::io::Error::other(
                            "隔离路径 .backup-quarantine 刚被创建但不是普通目录（拒绝跟随符号链接）",
                        ));
                    }
                }
                Err(ce) => return Err(ce),
            }
        }
        Err(e) => return Err(e),
    }
    // 已存在目录也强制 0700。
    //
    // **2.3.7（P3-02）**：按 fd 收权限并校验目标确实是目录（`O_DIRECTORY|O_NOFOLLOW`）——
    // 2.3.6 的 `set_permissions(path)` 在 lstat 之后被换成符号链接时会 chmod 链接目标。
    //
    // **2.3.8（P3-03）**：失败**不再无条件继续** —— 只有当目录的实际权限已无组/其他位
    // （即已经具备 0700 级保护）时才继续；否则拒绝移入并计入 `quarantine_insecure`。
    if let Err(e) = set_dir_mode_no_follow(&qdir, 0o700) {
        let secured = std::fs::symlink_metadata(&qdir)
            .map(|m| m.permissions().mode() & 0o077 == 0)
            .unwrap_or(false);
        if !secured {
            stats.quarantine_insecure += 1;
            return Err(std::io::Error::other(format!(
                "隔离目录 {} 权限不达 0700（{e}）⇒ 拒绝移入：不制造“已隔离”的错觉；\
                 请以 root `chmod 0700` 或删除含 token 的备份",
                qdir.display()
            )));
        }
        tracing::warn!(
            quarantine = %qdir.display(),
            error = %e,
            "隔离目录无法置为 0700，但组/其他权限已为 0 ⇒ 继续隔离（内容是含 token 的备份）"
        );
    }
    // **2.4.3（P3-03）**：文件名按 **`OsStr` 原始字节**派生 —— 不再要求 UTF-8。
    // 2.4.2 及更早在这里 `to_str()` 失败就返回 `InvalidInput`（"旧备份路径没有合法文件名"），
    // 于是非 UTF-8 名的 root-owned 宽备份在 chmod EPERM 时**既不收窄也不隔离**、原地保留
    // —— 2.4.2 的 P2-01 只把"识别 / 去重 / 收窄"三段改成按字节，隔离这一段没闭环。
    let Some(name) = backup.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "旧备份路径没有合法文件名",
        ));
    };
    let safe = quarantine_file_name_os(name);
    let ts = now_unix_secs();
    let pid = std::process::id();
    for attempt in 0..100u32 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        // 目标名 = `{ts}-{pid}-` + 派生名 + 可选 `-{attempt}`（全部按**原始字节**拼接）。
        let mut dest_name = format!("{ts}-{pid}-").into_bytes();
        dest_name.extend_from_slice(safe.as_bytes());
        dest_name.extend_from_slice(suffix.as_bytes());
        let dest = qdir.join(OsString::from_vec(dest_name));
        match move_no_replace(backup, &dest) {
            Ok(()) => {
                // P3-07：隔离文件本身也尽力 0600（目录 0700 之外的第二道防线）。
                //
                // **2.3.7（P3-02）**：用 `O_NOFOLLOW` + fd 级 fchmod（`set_mode_no_follow`），
                // 不再按路径 `set_permissions`（2.3.6 会跟随符号链接改到目录外）。
                if let Err(e) = set_mode_no_follow(&dest, 0o600) {
                    tracing::warn!(
                        quarantine = %dest.display(),
                        error = %e,
                        "隔离文件无法置为 0600（依赖目录 0700 保护）；请手工 chmod"
                    );
                }
                if !sync_parent_dir_best_effort(dir) {
                    tracing::warn!("隔离后配置目录 fsync 失败（rename 已完成）");
                }
                if let Err(e) = sync_dir(&qdir) {
                    tracing::warn!(
                        quarantine = %qdir.display(),
                        error = %e,
                        "隔离目录 fsync 失败（rename 已完成）"
                    );
                }
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "隔离文件名冲突重试 100 次仍失败",
    ))
}

/// **2.3.8（P3-04）**：`migrate-config` 的写前备份 —— **独占创建**（`O_EXCL`，绝不覆盖同秒
/// 既有备份）、**不跟随符号链接**（`O_NOFOLLOW`，避免写穿到链接目标）、创建即窄权限。
///
/// 2.3.7 及更早用 `std::fs::copy(&p, &bak)`：目标已存在 ⇒ 截断覆盖（同一秒跑两次
/// `migrate-config` 会丢掉第一个回滚点）；目标是符号链接 ⇒ **写入链接目标**（root 运行时
/// 可被诱导写任意文件）。现在：
/// * `create_new(true)` ⇒ 名字已存在即 `EEXIST`，调用方 fail-closed 并提示重试；
/// * `O_NOFOLLOW` ⇒ 符号链接同样 `EEXIST`，不写穿；
/// * 权限直接按 [`startup_backup_mode`]（`(源 & 0640) | 0600`），不留"先宽后窄"窗口；
/// * 任何一步失败都删除半成品（与启动备份同口径）。
fn write_migrate_config_backup(src: &Path, bak: &Path) -> std::io::Result<()> {
    // **2.3.9（P3-05）**：流式复制（`io::copy`），不再把整份配置**又**读进内存一遍。
    // 2.3.8 的 `fs::read` 让 peak RSS ≈ 配置大小 × 2~3（`migrate-config` 调用本函数前已把
    // 内容读成 String + Value），大配置下有 OOM 风险；2.3.7 及更早的 `fs::copy` 是流式的。
    let mode = startup_backup_mode(src).unwrap_or(0o600);
    let mut input = std::fs::File::open(src)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(bak)?;
    let written = std::io::copy(&mut input, &mut f).and_then(|_| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = std::fs::remove_file(bak);
        return Err(e);
    }
    if let Err(e) = set_open_permissions(&f, mode) {
        drop(f);
        let _ = std::fs::remove_file(bak);
        return Err(e);
    }
    drop(f);
    if let Err(e) = sync_parent_dir(bak) {
        tracing::warn!(
            backup = %bak.display(),
            error = %e,
            "migrate-config 备份已写盘，但父目录 fsync 失败：崩溃后目录项可能丢失（只 WARN）"
        );
    }
    Ok(())
}

/// **2.3.6（P3-02）/ 2.3.7（P2-02/P3-04）**：**不覆盖**地把 `src` 移到 `dest`。
///
/// Unix `rename(2)` 对已存在目标是**原子替换**（不会返回 EEXIST），2.3.5 的
/// `AlreadyExists => continue` 分支是死代码，同秒/同 PID 重名会静默覆盖旧隔离文件。
///
/// **2.3.7（P2-02）**：2.3.6 用 `hard_link` + `remove_file` 模拟 move —— 两者之间不是原子
/// 的：若进程在 `link` 之后、`unlink` 之前崩溃，**原备份路径会留下 nlink=2 的同 inode**；
/// 下次启动 hardening 按 P3-03 把 `nlink>1` 一律当硬链接跳过 ⇒ 含 token 的宽权限备份
/// 永久不再被收窄。现在优先用 Linux `renameat2(RENAME_NOREPLACE)`：内核保证
/// “要么原子改名、要么 EEXIST”，没有中间态。仅当文件系统/内核不支持时退回
/// `hard_link` + `unlink`（再退回 `O_EXCL` 占位 + `rename`）。
fn move_no_replace(src: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        #[cfg(test)]
        if crate::test_hooks::force_move_fallback() {
            return move_no_replace_fallback(src, dest);
        }
        match rename_noreplace(src, dest) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
            Err(e) if is_noreplace_unsupported(&e) => { /* 退回 hard_link 路径 */ }
            Err(e) => return Err(e),
        }
    }
    move_no_replace_fallback(src, dest)
}

/// Linux `renameat2(..., RENAME_NOREPLACE)`；用 `syscall` 而不是 libc 的 `renameat2` 符号，
/// 避免不同 libc（glibc/musl）导出差异。
#[cfg(target_os = "linux")]
fn rename_noreplace(src: &Path, dest: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    fn cstr(p: &Path) -> std::io::Result<std::ffi::CString> {
        std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "路径包含 NUL 字节，无法 renameat2",
            )
        })
    }
    let s = cstr(src)?;
    let d = cstr(dest)?;
    // RENAME_NOREPLACE = 1（linux/fs.h）；libc 各版本常量导出不一致，故本地定义。
    const RENAME_NOREPLACE: libc::c_uint = 1;
    // SAFETY: 两个 CString 在调用期间存活；AT_FDCWD 表示按当前工作目录解释相对路径
    // （绝对路径不受影响）；系统调用只读两个路径指针。
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            s.as_ptr(),
            libc::AT_FDCWD,
            d.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// `renameat2(RENAME_NOREPLACE)` 不可用的 errno（旧内核 / 不支持该 flag 的 FS）。
#[cfg(target_os = "linux")]
fn is_noreplace_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
    )
}

/// `renameat2` 不可用时的兼容实现：`hard_link`（目标存在 ⇒ EEXIST，天然不覆盖）再删源；
/// 文件系统不支持硬链接时 `O_EXCL` 占位 + `rename` 覆盖自己的占位。
fn move_no_replace_fallback(src: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(src, dest) {
        Ok(()) => match std::fs::remove_file(src) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(dest);
                Err(e)
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EPERM)
                    | Some(libc::EOPNOTSUPP)
                    | Some(libc::ENOSYS)
                    | Some(libc::EXDEV)
                    | Some(libc::EMLINK)
            ) =>
        {
            move_via_placeholder(src, dest)
        }
        Err(e) => Err(e),
    }
}

/// `O_EXCL` 占位 + `rename`（占位名由内核保证唯一）；**rename 失败必须清掉占位**，
/// 否则 0700 隔离目录里留下 0 字节垃圾（2.3.6 的 P3-04）。
fn move_via_placeholder(src: &Path, dest: &Path) -> std::io::Result<()> {
    let placeholder = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest)?;
    drop(placeholder);
    #[cfg(test)]
    if crate::test_hooks::fail_placeholder_rename() {
        let _ = std::fs::remove_file(dest);
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
    match std::fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(dest);
            Err(e)
        }
    }
}

/// **2.4.3（P3-03）**：隔离副本名的字节上限（留足 `{ts}-{pid}-` 与 `-{attempt}` 的空间）。
const QUARANTINE_NAME_MAX: usize = 160;
/// 截断后保留的前缀字节数（16 hex + `-` = 17 留给哈希）。
const QUARANTINE_NAME_CUT: usize = 96;

/// **2.3.6（P3-02）**：隔离文件名超过 `NAME_MAX`（255）时截断 + 稳定哈希，避免
/// `ENAMETOOLONG` 让启动失败。留足 `{ts}-{pid}-` 与 `-{attempt}` 的空间。
///
/// **2.4.3（P3-03）**：上限/截断点提为常量，供 `OsStr` 口径的
/// [`quarantine_file_name_os`] 复用；UTF-8 名的派生结果与 2.4.2 **逐字节一致**。
fn quarantine_file_name(name: &str) -> String {
    if name.len() <= QUARANTINE_NAME_MAX {
        return name.to_string();
    }
    let mut cut = QUARANTINE_NAME_CUT.min(name.len());
    while cut > 0 && !name.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}-{:016x}", &name[..cut], fnv1a64(name))
}

/// **2.4.3（P3-03）**：隔离副本名的 **`OsStr`** 口径 —— UTF-8 名继续走
/// [`quarantine_file_name`]（字符边界安全，**与 2.4.2 逐字节一致**）；非 UTF-8 名按
/// **原始字节**截断 + FNV（与 [`bounded_os_name`] 同族的按字节派生：保留非法字节，
/// 不把它们替换成 U+FFFD，也不要求后缀是 UTF-8）。
fn quarantine_file_name_os(name: &OsStr) -> OsString {
    match name.to_str() {
        Some(s) => OsString::from(quarantine_file_name(s)),
        None => {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let bytes = name.as_bytes();
            if bytes.len() <= QUARANTINE_NAME_MAX {
                return name.to_os_string();
            }
            let mut out = bytes[..QUARANTINE_NAME_CUT].to_vec();
            out.extend_from_slice(format!("-{:016x}", fnv1a64_bytes(bytes)).as_bytes());
            OsString::from_vec(out)
        }
    }
}

/// 稳定的 64 位 FNV-1a（不依赖 `DefaultHasher` 的实现细节/随机种子）。
fn fnv1a64(s: &str) -> u64 {
    fnv1a64_bytes(s.as_bytes())
}

/// 同上，但输入是**原始字节**（非 UTF-8 文件名的有界派生用；2.4.0/P3-01）。
fn fnv1a64_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Linux 单个文件名的字节上限（`NAME_MAX`）；超长会让 `open(O_CLOEXEC|O_EXCL)` 返回
/// `ENAMETOOLONG`。
const NAME_MAX_BYTES: usize = 255;

/// **2.3.8（P3-05）**：备份基名里"配置文件名"部分允许的最大长度。
///
/// 最终名字 = `<派生名>.bak.<label>-<ts>[-<seq>]`；最坏后缀 = `.bak.`(5) + `v4`(2) +
/// `-`(1) + ts(10 位真实值) + `-999`(4) = 22 ⇒ 派生名 ≤ 233。派生名自身 =
/// 截断前缀 + `-` + 16 hex ⇒ 前缀长度 = 233 - 17 = 216。
const BACKUP_CFG_NAME_MAX: usize = 233;

/// **2.3.8（P3-05）**：备份名里的配置名**有界派生** —— 超长时截断 + 稳定哈希。
///
/// 动机：`quarantine_file_name` 早就对**隔离副本名**做了截断（2.3.6），但**启动备份名**
/// 没有；配置文件名 ≥ ~238 B 时，`changed=true` 的启动会因 `ENAMETOOLONG` 直接 exit(2)。
///
/// 兼容性：识别侧（[`is_product_startup_backup_name`]、[`find_identical_startup_backup`]）
/// **同时**接受原名字与派生名字，因此 2.3.7 及更早创建的长名备份仍然会被收窄；新备份一律
/// 用派生名字创建，保证"创建得出来、也一定认得回来"（P3-09 的不变式）。
fn backup_cfg_name(cfg_name: &str) -> String {
    if cfg_name.len() <= BACKUP_CFG_NAME_MAX {
        return cfg_name.to_string();
    }
    let mut cut = BACKUP_CFG_NAME_MAX - 17; // 16 hex + '-'
    while cut > 0 && !cfg_name.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}-{:016x}", &cfg_name[..cut], fnv1a64(cfg_name))
}

/// **2.4.0（P3-01）**：**非 UTF-8** 文件名的"按字节"有界派生（不要求 UTF-8）。
///
/// 2.3.9 的 [`bounded_cfg_path`] 对非 UTF-8 名字原样返回，随后所有"生成新文件名"的地方都
/// 用 `Path::display()` 拼字符串：非 UTF-8 字节被替换成 U+FFFD ⇒ 派生出的路径**不再指向原
/// 目录**（父目录名被替换 ⇒ 备份写到不存在的路径 ⇒ 启动 `exit(2)`，且恢复指引
/// `migrate-config` 同样 ENOENT）；长名也不受 `NAME_MAX` 约束（`ENAMETOOLONG`）。
/// 这里保留原始字节（文件名允许任意字节），只做"截断 + 稳定哈希"。
fn bounded_os_name(name: &OsStr) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = name.as_bytes();
    if bytes.len() <= BACKUP_CFG_NAME_MAX {
        return name.to_os_string();
    }
    let cut = BACKUP_CFG_NAME_MAX - 17;
    let mut out = bytes[..cut].to_vec();
    out.extend_from_slice(format!("-{:016x}", fnv1a64_bytes(bytes)).as_bytes());
    OsString::from_vec(out)
}

/// 由配置路径派生备份基名（含目录，**原始字节**），并断言"基名 + 最坏后缀 ≤ NAME_MAX"。
fn backup_bak_base(p: &Path, label: &str) -> PathBuf {
    let base = bounded_cfg_path(p);
    let mut name = base
        .file_name()
        .map(OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".bak.{label}"));
    let bak = base.with_file_name(name);
    if let Some(n) = bak.file_name() {
        debug_assert!(
            file_name_len(&bak) + "-0000000000-999".len() <= NAME_MAX_BYTES,
            "备份基名过长：{}（{} B）",
            n.to_string_lossy(),
            file_name_len(&bak)
        );
    }
    bak
}

/// **2.3.9（P2-01）/ 2.4.0（P2-01/P3-01）**：配置路径的"有界派生"版本 —— 只用于在**同目录**
/// 生成新文件名；**目录部分与文件名的原始字节都保持不变**（2.3.9 用 `display()` 拼串，
/// 非 UTF-8 路径会被替换成 U+FFFD）。
///
/// 2.3.8 的 [`backup_cfg_name`] 只被启动备份路径（[`backup_bak_base`]）使用；`migrate-config`
/// 的写前备份与临时文件仍用 `{config}.bak.<ts>` / `{config}.tmp.<pid>`，配置名 ≥ ~245 B 时
/// 直接 `ENAMETOOLONG` —— 而启动备份失败时给出的恢复指引正是"改用 `migrate-config`"。
fn bounded_cfg_path(p: &Path) -> PathBuf {
    let Some(name) = p.file_name() else {
        return p.to_path_buf();
    };
    match name.to_str() {
        Some(n) => p.with_file_name(backup_cfg_name(n)),
        // **2.4.0（P3-01）**：非 UTF-8 名字按字节有界派生（保留原始字节）。
        None => p.with_file_name(bounded_os_name(name)),
    }
}

/// **2.3.9（P2-01）/ 2.4.0（P3-01）**：`migrate-config` 的写前备份路径（与启动备份共用同一
/// 有界派生名，且 `.bak.<ts>` 形态本就被 [`is_product_startup_backup_name`] 认作产品备份
/// ⇒ 下次启动会照常收窄）。后缀按 `OsStr` 追加，保留目录的原始字节。
fn migrate_config_backup_path(p: &Path, ts: u64) -> PathBuf {
    let mut os = bounded_cfg_path(p).into_os_string();
    os.push(format!(".bak.{ts}"));
    let bak = PathBuf::from(os);
    debug_assert!(file_name_len(&bak) <= NAME_MAX_BYTES);
    bak
}

/// **2.3.9（P2-01）/ 2.4.0（P3-01）**：`migrate-config` 的临时文件路径（同样有界派生：
/// `{config}.tmp.<pid>` 对长配置名同样会在 `rename` 之前 `ENAMETOOLONG`）。
fn migrate_config_tmp_path(p: &Path) -> PathBuf {
    let mut os = bounded_cfg_path(p).into_os_string();
    os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(os);
    debug_assert!(file_name_len(&tmp) <= NAME_MAX_BYTES);
    tmp
}

/// 文件名的字节长度（Unix：`OsStr` 的原始字节；没有文件名 ⇒ 0）。
fn file_name_len(p: &Path) -> usize {
    use std::os::unix::ffi::OsStrExt;
    p.file_name().map(|n| n.as_bytes().len()).unwrap_or(0)
}

/// 当前 Unix 秒（取不到时 0）。
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// **2.3.5（P2-01）/ 2.3.6（P2-04）**：harden 的启动入口。
///
/// 2.3.5 在清理失败时 `exit(2)`；在"配置目录不可写 + root-owned 宽备份"的机器上会变成
/// systemd 每 2 s 重启一次的循环（P2-04）。2.3.6 起清理**永不影响启动**：失败已在
/// [`harden_startup_backup_permissions`] 内部逐项 WARN + 计数。
fn harden_startup_backup_permissions_or_warn(cfg_path: Option<&Path>) {
    let _stats = harden_startup_backup_permissions(cfg_path);
}
/// **2.3.6（P3-01）**：进程内测试钩子（`#[cfg(test)]`）。用 thread-local 而非全局静态，
/// 避免 `cargo test` 的并行用例互相污染（每个测试跑在独立线程上）。
#[cfg(test)]
mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static FAIL_SET_PERMISSIONS: Cell<bool> = const { Cell::new(false) };
        static FAIL_SET_PERMISSIONS_ERRNO: Cell<i32> = const { Cell::new(0) };
        static FAIL_DIR_FSYNC: Cell<bool> = const { Cell::new(false) };
        static FAIL_QUARANTINE: Cell<bool> = const { Cell::new(false) };
        static FORCE_MOVE_FALLBACK: Cell<bool> = const { Cell::new(false) };
        static FAIL_PLACEHOLDER_RENAME: Cell<bool> = const { Cell::new(false) };
        /// **2.3.8（P3-03）**：模拟"隔离目录无法置为 0700"（root-owned 目录 / 只读挂载）。
        static FAIL_DIR_MODE_NOFOLLOW: Cell<bool> = const { Cell::new(false) };
        /// **2.3.8（P3-02）**：模拟"隔离目录在 lstat 与 create 之间被另一实例创建"的竞态。
        static RACE_QUARANTINE_DIR: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn fail_set_permissions() -> bool {
        FAIL_SET_PERMISSIONS.with(Cell::get)
    }

    pub(super) fn fail_set_permissions_errno() -> Option<i32> {
        let v = FAIL_SET_PERMISSIONS_ERRNO.with(Cell::get);
        (v != 0).then_some(v)
    }

    pub(super) fn fail_dir_fsync() -> bool {
        FAIL_DIR_FSYNC.with(Cell::get)
    }

    pub(super) fn fail_quarantine() -> bool {
        FAIL_QUARANTINE.with(Cell::get)
    }

    pub(super) fn force_move_fallback() -> bool {
        FORCE_MOVE_FALLBACK.with(Cell::get)
    }

    pub(super) fn fail_placeholder_rename() -> bool {
        FAIL_PLACEHOLDER_RENAME.with(Cell::get)
    }

    pub(super) fn fail_dir_mode_no_follow() -> bool {
        FAIL_DIR_MODE_NOFOLLOW.with(Cell::get)
    }

    pub(super) fn race_quarantine_dir() -> bool {
        RACE_QUARANTINE_DIR.with(Cell::get)
    }

    pub(super) fn set_fail_set_permissions(on: bool) {
        FAIL_SET_PERMISSIONS.with(|c| c.set(on));
    }

    pub(super) fn set_fail_set_permissions_errno(errno: i32) {
        FAIL_SET_PERMISSIONS_ERRNO.with(|c| c.set(errno));
    }

    pub(super) fn set_fail_dir_fsync(on: bool) {
        FAIL_DIR_FSYNC.with(|c| c.set(on));
    }

    pub(super) fn set_fail_quarantine(on: bool) {
        FAIL_QUARANTINE.with(|c| c.set(on));
    }

    pub(super) fn set_force_move_fallback(on: bool) {
        FORCE_MOVE_FALLBACK.with(|c| c.set(on));
    }

    pub(super) fn set_fail_placeholder_rename(on: bool) {
        FAIL_PLACEHOLDER_RENAME.with(|c| c.set(on));
    }

    pub(super) fn set_fail_dir_mode_no_follow(on: bool) {
        FAIL_DIR_MODE_NOFOLLOW.with(|c| c.set(on));
    }

    pub(super) fn set_race_quarantine_dir(on: bool) {
        RACE_QUARANTINE_DIR.with(|c| c.set(on));
    }
}

/// 找一份与 `cfg_path` **当前字节**完全相同的 `config.json.bak.{label}-<ts>[-<seq>]`。
///
/// 用于"同一迁移只备份一次"的幂等判据（**2.3.3 / P3-03**）：`state_persist=false` 时
/// 启动归一结果不会写回 `config.json`，每次启动都会再次检测到同样的变更；若每次都新建
/// 备份，`.bak` 会随重启次数无限增长。内容相同 ⇒ 已有可回滚点 ⇒ 跳过。
///
/// **2.3.6（P2-05/P3-03）/ 2.3.7（P1-01/P2-03）**：只读普通文件（`O_NONBLOCK` + `fstat`），
/// 以及**按当前配置长度自适应**的上限，不碰 FIFO/设备/符号链接/硬链接；命中多份相同内容时
/// **全部**校验并收窄（2.3.5 只收 `sort` 后最后一份）。收窄失败**只 WARN**（hardening 已先
/// 跑过；这里再失败不应让服务进入重启循环）。
///
/// **2.3.7（P1-01/P2-03）**：读**当前配置**不再套用备份的 4 MiB / `nlink==1` 限制
/// （配置 > 4 MiB 或被硬链接时 2.3.6 会失去去重、每次启动多一份备份）；候选备份的读取
/// 上限 = 当前配置长度（内容相同 ⇒ 长度必然相同，更大的文件 fstat 直接跳过、不读内容）。
fn find_identical_startup_backup(cfg_path: &Path, label: &str) -> std::io::Result<Option<PathBuf>> {
    let dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(cfg_name) = cfg_path.file_name() else {
        return Ok(None);
    };
    // **2.3.8（P3-05）**：同时匹配"有界派生名"与"原名字"两种前缀（旧长名备份仍能去重）。
    // **2.4.2（P2-01）**：按**原始字节**匹配 —— 2.4.1 在这里要求 `to_str()`，非 UTF-8 配置名
    // 直接返回 `None` ⇒ 去重失效，每次 changed 启动都新建一份 `.bak.*`（可无界增长）。
    use std::os::unix::ffi::OsStrExt;
    let bounded = backup_cfg_name_os(cfg_name);
    let mk_prefix = |base: &OsStr| -> Vec<u8> {
        let mut v = base.as_bytes().to_vec();
        v.extend_from_slice(format!(".bak.{label}-").as_bytes());
        v
    };
    let mut prefixes: Vec<Vec<u8>> = vec![mk_prefix(bounded.as_os_str())];
    if bounded.as_os_str() != cfg_name {
        prefixes.push(mk_prefix(cfg_name));
    }
    let Ok(Some(current)) = read_regular_bounded(cfg_path, false, STARTUP_CONFIG_MAX_BYTES, false)
    else {
        return Ok(None);
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(None);
    };
    let want = startup_backup_mode(cfg_path).unwrap_or(0o640);
    let read_limit = current.len() as u64;
    let mut hits: Vec<PathBuf> = Vec::new();
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        let Some(name) = path.file_name() else {
            continue;
        };
        let Some(suffix) = prefixes
            .iter()
            .find_map(|p| name.as_bytes().strip_prefix(p.as_slice()))
        else {
            continue;
        };
        let Ok(suffix) = std::str::from_utf8(suffix) else {
            continue;
        };
        if !is_timestamp_suffix(suffix) {
            continue;
        }
        match read_regular_bounded(&path, true, read_limit, true) {
            Ok(Some(bytes)) if bytes == current => hits.push(path),
            _ => {}
        }
    }
    hits.sort();
    for hit in &hits {
        let Ok(md) = std::fs::symlink_metadata(hit) else {
            continue;
        };
        if !md.file_type().is_file() || md.nlink() > 1 {
            continue;
        }
        let got = md.permissions().mode() & 0o777;
        if got & !want == 0 {
            continue;
        }
        tracing::warn!(
            backup = %hit.display(),
            got = format!("{got:o}"),
            want = format!("{want:o}"),
            "启动备份权限宽于源文件/0640：正在收窄（备份可能含 API token）"
        );
        match narrow_backup_permissions(hit, want, false) {
            Ok(()) => {
                let _ = sync_parent_dir_best_effort(hit);
            }
            Err(e) => {
                tracing::warn!(
                    backup = %hit.display(),
                    error = %e.text(),
                    "启动备份权限收窄失败：保留原状并继续启动（hardening 已尝试过；可用性优先）"
                );
            }
        }
    }
    Ok(hits.pop())
}

/// **2.1.20（A-07）**：当 `config.json` 的 `rules` 会被独立规则文件**遮蔽**时打 WARN。
///
/// 判据（与权威来源同源）：`rule_local_file` 指向的文件**存在**（`subscribe.rs` 的
/// `local_rules_with_drops` 就是"存在即只用它"）**且** `cfg["rules"]` 非空**且**两侧内容
/// 不同 ⇒ 配置里那份**不会生效**。
///
/// 返回 `(影子条数, 权威文件路径)`（供单测断言；`None` = 没有被遮蔽）。
pub fn warn_if_config_rules_are_shadowed(cfg: &Value) -> Option<(usize, String)> {
    let path = cfg.get("rule_local_file").and_then(Value::as_str)?;
    if path.trim().is_empty() {
        return None;
    }
    if !std::path::Path::new(path).is_file() {
        // 文件不存在 ⇒ `config.json.rules` 正是**生效**的那一份（兜底路径），无需告警。
        return None;
    }
    let cfg_rules = cfg.get("rules").and_then(Value::as_array);
    let n = cfg_rules.map(|a| a.len()).unwrap_or(0);
    if n == 0 {
        return None;
    }
    // 只在"两侧确实不同"时告警（相同 ⇒ 无遮蔽风险，避免每次启动都刷日志）。
    let same = std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|disk| {
            let disk_list = disk
                .get("rules")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let cfg_list = cfg_rules.cloned().unwrap_or_default();
            disk_list == cfg_list
        })
        .unwrap_or(false);
    if same {
        return None;
    }
    tracing::warn!(
        config_rules = n,
        authoritative = path,
        "**`config.json` 里的 `rules`（{n} 条）当前不会生效**：独立规则文件 `{path}` 已存在，\
         规则解析器**只**以该文件为权威（`config.json.rules` 仅在文件缺失时作兜底），\
         而 `GET /api/config` 仍会回显这些规则 ⇒ 控制台显示与实际生效可能不一致。\
         让它们生效的两种做法：① 用控制台「分流规则」/ `POST /api/rules` 写入（写进独立文件）；\
         ② 删除 `{path}` 后重启（此时 `config.json.rules` 成为权威）。"
    );
    Some((n, path.to_string()))
}

/// **2.1.16（修复项 6）**：配置 schema 版本迁移（**只做加法**）。
///
/// 版本表（见 `README.md`「配置 schema 版本与迁移」）：
/// - **1** = 2.1.0 … 2.1.15（无 `config_version` 键）。迁移 1→2：写入显式版本号 +
///   本轮新增键的默认值（`udp_workers=0` / `single_flight=true` / `warmup{...}`）；
/// - **2** = 2.1.16 … 2.1.21（`rules` 镜像键仍在 `config.json` 里）；
/// - **3** = 2.1.22 … 2.3.0：规则唯一真源 = `state/rules.json`，
///   `config.json` 的 `rules` 镜像键**在迁移中删除**（见 `migrate_v2_to_v3`）；
/// - **4** = 2.3.1：补 `api.trusted_proxies=[]` 子键（新装/升级形状一致），并把旧 PUT
///   遗留的 `host:port` / `addr:port` 归一为 `host` + `port`（见 `normalize_v4_shape`）。
///   **2.3.3（P3-03）起**：这两项**与版本解耦** —— 每次启动都会幂等检测，v4 残留形态
///   同样会被修好并纳入启动写前备份。
///
/// 返回 `(来源版本, 人类可读的迁移步骤列表)`。
///
/// **只做加法**（唯一例外是 2→3 的"删除镜像键"，它是本阶段的验收要求，且
/// **迁移前会先做加法导入**：`config.json.rules` 的内容先落进 `state/rules.json`，
/// 内容不会丢。见 `migrate_v2_to_v3` 的文档）。
/// 未来版本（`> CURRENT`）由 [`validate_schema`] 报错拒绝（旧二进制不得跑新配置）。
fn migrate_schema(cfg: &mut Value) -> (u32, Vec<String>) {
    migrate_schema_at(cfg, None)
}

/// 带 `state_dir` 的版本（迁移 2→3 需要**真源文件路径**才能做加法导入）。
///
/// `state_dir = None`（`check-config` 等离线只读场景）⇒ 只做**无损**的版本与键处理：
/// 补 `state_dir` 默认值、把 `config_version` 提到 3，但**不删除** `rules` 镜像键
/// （没有地方安放它 ⇒ 删了就真丢了）。
fn migrate_schema_at(cfg: &mut Value, state_dir: Option<&std::path::Path>) -> (u32, Vec<String>) {
    migrate_schema_full(cfg, state_dir, false)
}

/// 完整形态：`dry_run = true` ⇒ **不写任何文件**（连"加法导入真源"也不做），
/// 只报告将要做的步骤（`--dry-run` 的承诺是"未写任何文件"，不能偷偷建真源）。
fn migrate_schema_full(
    cfg: &mut Value,
    state_dir: Option<&std::path::Path>,
    dry_run: bool,
) -> (u32, Vec<String>) {
    let from = cfg
        .get("config_version")
        .and_then(v_u64)
        .map(|v| v as u32)
        .unwrap_or(LEGACY_CONFIG_VERSION);
    let mut steps: Vec<String> = Vec::new();
    if from < 2 {
        let obj = match cfg.as_object_mut() {
            Some(o) => o,
            None => return (from, steps),
        };
        if obj.get("udp_workers").is_none() {
            obj.insert("udp_workers".into(), json!(0));
            steps.push("v1→v2: 补 udp_workers=0（自动 = CPU 核数，封顶 8）".into());
        }
        if obj.get("single_flight").is_none() {
            obj.insert("single_flight".into(), json!(true));
            steps.push("v1→v2: 补 single_flight=true（同键并发 miss 合并为一次上游）".into());
        }
        if obj.get("warmup").is_none() {
            obj.insert(
                "warmup".into(),
                json!({"enabled": true, "queries": 3, "timeout_ms": 3000}),
            );
            steps.push("v1→v2: 补 warmup={enabled:true,queries:3,timeout_ms:3000}".into());
        }
        if obj.get("config_version").is_none() {
            steps.push(format!(
                "v1→v2: 写入 config_version={CURRENT_CONFIG_VERSION}"
            ));
        }
        obj.insert("config_version".into(), json!(CURRENT_CONFIG_VERSION));
    }
    // ---- 2.1.22：2 → 3（规则唯一真源 + 删除 `config.json.rules` 镜像）----
    if from < 3 {
        steps.extend(migrate_v2_to_v3(cfg, state_dir, dry_run));
        if let Some(o) = cfg.as_object_mut() {
            o.insert("config_version".into(), json!(CURRENT_CONFIG_VERSION));
        }
        steps.push(format!(
            "v2→v3: 写入 config_version={CURRENT_CONFIG_VERSION}"
        ));
    }
    // ---- **2.3.3（P3-03）：v4 形状归一与版本解耦** ----
    // 2.3.2 只在 `from < 4` 时补 `api.trusted_proxies` 子键、归一旧 `host:port`。于是
    // "已是 v4 但残留旧形态"（手工编辑 / `state_persist=false` 未落盘 / 回滚后再改回…）
    // 既不归一、也没有启动备份。2.3.3 起这两步**每次启动都跑且幂等**：已符合形状 ⇒ 零步骤
    // （`changed=false` ⇒ 不产生备份）；有残留 ⇒ 进 steps 并触发写前备份。
    steps.extend(normalize_v4_shape(cfg));
    if from < 4 {
        if let Some(o) = cfg.as_object_mut() {
            o.insert("config_version".into(), json!(CURRENT_CONFIG_VERSION));
        }
        steps.push(format!(
            "v3→v4: 写入 config_version={CURRENT_CONFIG_VERSION}"
        ));
    }
    (from, steps)
}

/// **2.3.1（P3-04/P3-06）/ 2.3.3（P3-03）：v4 配置形状归一（与 `config_version` 解耦）**。
///
/// 两项**等价改写 / 纯加法**（不删除用户数据）：
/// 1. **P3-04**：补 `api.trusted_proxies: []` 子键 —— 模板/新装一直是 4 个子键，
///    而升级配置只有 3 个（`host/port/token`）；补齐后新装与升级形状一致，
///    `GET /api/config.api` 不再缺字段（行为不变：缺省 `[]` = 不采信 XFF）。
/// 2. **P3-06**：旧版 PUT 落库的 `host="1.1.1.1:53"` / `"name:53"` / `"[::1]:53"` /
///    `addr="...:port"` 归一为 `host`（或 `addr`）+ 独立 `port`，并 WARN 一次。
///    连接层此前把它当 hostname 解析 ⇒ 必然失败（需人工归一）；现在启动即等价归一，
///    连接目标不变（同 host + 同端口），只是形态合法化。
///
/// **幂等**：已符合 v4 形状 ⇒ 返回**空** `Vec`（无步骤 ⇒ 启动不生成备份）。
/// **2.3.3（P3-03）起在每次启动都调用**（不再只在 `from < 4` 时调用）：手工编辑、
/// `state_persist=false` 未落盘、回滚后再改回等路径留下的 v4 残留形态同样会被修好。
///
/// **启动会持久化归一（2.3.2 / P3-01 文案统一；2.3.3 备份判据与版本解耦）**：归一结果只在
/// 内存里构造，但启动后 state 的首次提交（`writer=subscribe:refresh`）会把它写回
/// `config.json`；因此启动路径在**任何 state 提交之前**按 `changed` 备份为
/// `config.json.bak.v{from|v4}-<ts>`（见 [`backup_config_before_startup_migration`]）。
/// `migrate-config` 命令则走自己的 `.bak.<ts>` 备份 + 原子写回。
fn normalize_v4_shape(cfg: &mut Value) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    // ① `api.trusted_proxies` 子键。
    if let Some(api) = cfg.get_mut("api").and_then(Value::as_object_mut) {
        if !api.contains_key("trusted_proxies") {
            api.insert("trusted_proxies".into(), json!([]));
            steps.push(
                "补 api.trusted_proxies=[]（受信反向代理；空 = 不采信 X-Forwarded-For）".into(),
            );
        }
    }
    // ② 旧 `host:port` / `addr:port` 归一。
    steps.extend(normalize_legacy_upstream_host_ports(cfg));
    steps
}

/// **2.3.1（P3-06）/ 2.3.3（P3-03）**：把旧版 PUT 遗留的 `host:port` / `addr:port` 幂等
/// 归一为 `host`/`addr` + `port`。已归一 ⇒ 返回空 `Vec`。
fn normalize_legacy_upstream_host_ports(cfg: &mut Value) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    let Some(list) = cfg.get_mut("upstreams").and_then(Value::as_array_mut) else {
        return steps;
    };
    for (index, u) in list.iter_mut().enumerate() {
        let Some(o) = u.as_object_mut() else {
            continue;
        };
        let host_old = o.get("host").and_then(Value::as_str).map(str::to_string);
        let addr_old = o.get("addr").and_then(Value::as_str).map(str::to_string);
        let host_norm = host_old.as_deref().and_then(split_legacy_host_port);
        let addr_norm = addr_old.as_deref().and_then(split_legacy_host_port);
        let Some(embedded_port) = host_norm
            .as_ref()
            .map(|(_, p)| *p)
            .or_else(|| addr_norm.as_ref().map(|(_, p)| *p))
        else {
            continue;
        };
        if let Some((base, _)) = host_norm {
            o.insert("host".into(), json!(base));
        }
        if let Some((base, _)) = addr_norm {
            o.insert("addr".into(), json!(base));
        }
        o.insert("port".into(), json!(embedded_port));
        let id = o
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let old = host_old.or(addr_old).unwrap_or_default();
        tracing::warn!(
            upstream = %id,
            index,
            old = %old,
            port = embedded_port,
            "旧版 PUT 遗留的 \"host:port\" 已**启动时自动归一**为 host + port（连接目标不变）；\
             2.3.3 起该归一与 config_version 解耦（每次启动幂等检测）；本次启动若有任何配置\
             变更，会在 state 首次提交前备份为 `config.json.bak.v{{from|v4}}-<ts>`\
             （也可用 `ebpdns migrate-config` 主动完成并备份）"
        );
        steps.push(format!(
            "归一化上游 #{index}（{id}）的 host:port → host + port={embedded_port}"
        ));
    }
    steps
}

/// **2.1.22 阶段一：2 → 3 迁移**（规则唯一真源 `state/rules.json`，删除镜像键）。
///
/// 顺序**不可调换**（每一步都是"先加法、后减法"）：
/// 1. 读 `config.json.rules`（内存里那份，可能来自旧文件）；
/// 2. **加法**：`state/rules.json` 不存在且 `rules` 非空 ⇒ 先把它写进真源
///    （并打 INFO；`.bak.<ts>` 由调用方在写回前做）；
/// 3. **减法**：`config.json` 的 `rules` 键**删除**（内容已在真源里；`GET /api/config`
///    仍由真源派生 ⇒ 形状不变）。
///
/// `state_dir = None`（离线 `check-config`）⇒ 只补 `state_dir` 默认值，**不删**
/// `rules` 键（没有安放处，删了就真丢了）—— 并在步骤里写明这一点。
fn migrate_v2_to_v3(
    cfg: &mut Value,
    state_dir: Option<&std::path::Path>,
    dry_run: bool,
) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    if cfg.get("state_dir").is_none() {
        cfg["state_dir"] = json!(crate::main_state::DEFAULT_STATE_DIR);
        steps.push(format!(
            "v2→v3: 补 state_dir={}（可直接改这个键换 state/ 位置）",
            crate::main_state::DEFAULT_STATE_DIR
        ));
    }
    if cfg.get("state_persist").is_none() {
        cfg["state_persist"] = json!(true);
        steps.push("v2→v3: 补 state_persist=true（统一持久化事务开关）".into());
    }
    let rules = cfg.get("rules").and_then(Value::as_array).cloned();
    match state_dir {
        None => {
            if rules.as_ref().map(|a| !a.is_empty()).unwrap_or(false) {
                steps.push(
                    "v2→v3: **跳过删除 `config.json.rules`**（离线只读校验：没有 state/ 路径可安放它）"
                        .into(),
                );
            }
        }
        Some(dir) => {
            let auth = dir.join("rules.json");
            if dry_run {
                let n = rules.as_ref().map(|a| a.len()).unwrap_or(0);
                steps.push(format!(
                    "v2→v3: 【dry-run】将做加法导入：`config.json.rules`（{n} 条）→ {}，\
                     然后删除 `config.json.rules` 镜像键（**本次未写任何文件**）",
                    auth.display()
                ));
                return steps;
            }
            if let Some(arr) = &rules {
                if !arr.is_empty() && !auth.is_file() {
                    match crate::main_state::write_rules_source(&auth, arr) {
                        Ok(()) => steps.push(format!(
                            "v2→v3: **加法导入** {} 条规则 → {}（真源；已 fsync）",
                            arr.len(),
                            auth.display()
                        )),
                        Err(e) => {
                            // 导入失败 ⇒ **绝不删除镜像键**（否则规则只剩内存里一份）。
                            steps.push(format!(
                                "v2→v3: **加法导入失败**（{e}）⇒ 本次**保留** `config.json.rules` \
                                 （{n} 条）以免丢规则；修好权限后重跑 migrate-config",
                                n = arr.len()
                            ));
                            return steps;
                        }
                    }
                }
            }
            if cfg
                .as_object()
                .map(|o| o.contains_key("rules"))
                .unwrap_or(false)
            {
                let n = rules.as_ref().map(|a| a.len()).unwrap_or(0);
                if auth.is_file() {
                    cfg.as_object_mut().map(|o| o.remove("rules"));
                    steps.push(format!(
                        "v2→v3: **删除** `config.json.rules` 镜像键（{n} 条已在真源 {} 中）",
                        auth.display()
                    ));
                } else if n == 0 {
                    cfg.as_object_mut().map(|o| o.remove("rules"));
                    steps.push("v2→v3: 删除空的 `config.json.rules` 镜像键".into());
                } else {
                    steps.push(
                        "v2→v3: **保留** `config.json.rules`（真源不存在且导入未成功）".into(),
                    );
                }
            }
        }
    }
    steps
}

/// 返回配置对象里**不属于规范键集**的顶层键（排序稳定）。
///
/// 通用规则：历史版本移除的键、拼写错误的键一律按**未知键**处理 —— 只 WARN 并忽略，
/// 不逐一点名任何具体键名，也不改写用户文件。
fn unknown_top_level_keys(cfg: &Value) -> Vec<String> {
    let Some(obj) = cfg.as_object() else {
        return Vec::new();
    };
    let known: std::collections::HashSet<&str> = ebpdns_resolver::config::CONFIG_TOP_LEVEL_KEYS
        .iter()
        .copied()
        .collect();
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .cloned()
        .collect();
    unknown.sort_unstable();
    unknown
}

/// **2.1.16（修复项 6）**：离线配置校验（类型 / 范围 / 枚举 / 未知键）。
///
/// 返回 `(warnings, errors)`：
/// - `errors` 非空 ⇒ 配置**不可用**（`check-config` 退出码 2，服务启动也应拒绝）；
/// - `warnings` 只提示（未知键 / 弃用别名），不阻断启动。
///
/// 为什么需要它：2.1.15 及以前，配置里写错一个键名/policy 拼写**完全没有反馈** ——
/// `apply_cfg` 静默忽略未知键、`cache_policy` 的 `_ =>` 兜底成 `lru`，用户以为切了
/// tinylfu 实际跑的仍是 lru（控制台回显也看不出来）。本函数把这类"静默降级"变成
/// 可读错误 + 非零退出码。
///
/// **2.1.18（修复项 7）**：范围/类型/枚举规则**下沉**到
/// [`ebpdns_resolver::config::validate_write`] —— 那是 `PUT /api/config` 的**拒绝判据**，
/// 两处共用同一份实现，因此**不可能**出现"控制台存得进、check-config 报错"（或反向）。
/// 本函数只保留"只有离线校验才关心"的部分：未知键告警、`listen.*` / `api.*` 可解析性、
/// `config_version` 语义、以及 DNS 端口 `dns_port`（它不是 resolver 配置键）。
/// **2.2.0（能力 1/3/5）**：启动期硬拒绝清单（判据与 `check-config` 输出同源）。
///
/// 返回空 = 可以启动。非空 ⇒ 调用方逐条打印后 `exit(2)`（**不修改**用户配置文件）。
///
/// 为什么启动要**拒绝**而不是"WARN + 继续"：
/// * `cache_policy` 非 `s3fifo` ⇒ 静默换淘汰引擎会改变容量/命中率语义；
/// * 上游含 `dot`/`doq` ⇒ 若降级成 udp 就是"加密→明文"的静默安全降级；
/// * TLS 策略非法（如 `tls_ca_file` 指向不可读/非证书文件）⇒ 若退回系统根，
///   看似"能跑"，实际信任锚与运维预期完全不同。
pub fn startup_hard_rejections(cfg: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();

    // ① 缓存策略：2.2.0 唯一合法值 `s3fifo`。
    if let Some(p) = cfg.get("cache_policy").and_then(Value::as_str) {
        let n = p.trim().to_ascii_lowercase();
        if !matches!(n.as_str(), "s3fifo" | "s3-fifo") {
            out.push(format!(
                "`cache_policy` = {p:?} 已移除/非法：2.2.0 只提供 S3-FIFO（唯一合法值 s3fifo）。\
                 修复：把该键改为 \"s3fifo\"，或运行 `ebpdns migrate-config --config <路径>` \
                 （本工具不会自动修改你的配置）"
            ));
        }
    }

    // ② 上游协议：`dot`/`doq`（含 `tls://`/`quic://` 写法被解析后的等价形态）。
    if let Some(list) = cfg.get("upstreams").and_then(Value::as_array) {
        for (i, u) in list.iter().enumerate() {
            let proto = u.get("proto").and_then(Value::as_str).unwrap_or("");
            let n = proto.trim().to_ascii_lowercase();
            if matches!(n.as_str(), "dot" | "doq" | "tls" | "quic") {
                let id = u
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("<no-id>")
                    .to_string();
                out.push(format!(
                    "upstreams[{i}] (id={id}): proto={proto:?} —— {}。\
                     请把该上游改为 udp/tcp/doh/doh3（或删除该条）；配置文件不会被自动修改",
                    ebpdns_upstream::REMOVED_PROTO_MSG
                ));
            }
        }
    }

    // ③ TLS 策略（fail-closed）：取值枚举 / CA 文件可读且含证书 / 至少一个信任根。
    let min = cfg
        .get("tls_min_version")
        .and_then(Value::as_str)
        .unwrap_or("1.2");
    let ca = cfg.get("tls_ca_file").and_then(Value::as_str).unwrap_or("");
    let sys = cfg
        .get("tls_use_system_roots")
        .and_then(v_bool)
        .unwrap_or(true);
    match ebpdns_upstream::tls::TlsPolicy::from_config(min, sys, ca) {
        Ok(p) => {
            if let Err(e) = p.validate() {
                out.push(format!(
                    "TLS 策略非法：{e}（`tls_ca_file` 必须是可读 PEM 且至少含一张证书）"
                ));
            }
        }
        Err(e) => out.push(format!("TLS 策略非法：{e}")),
    }

    out
}

/// **2.2.0（能力 5）**：从已生效的 resolver 配置构造 TLS 策略（fail-closed）。
fn build_tls_policy(rc: &ResolverConfig) -> Result<Arc<ebpdns_upstream::tls::TlsPolicy>, String> {
    let p = ebpdns_upstream::tls::TlsPolicy::from_config(
        &rc.tls_min_version,
        rc.tls_use_system_roots,
        &rc.tls_ca_file,
    )?;
    p.validate()?;
    Ok(Arc::new(p))
}

fn validate_schema(cfg: &Value) -> (Vec<String>, Vec<String>) {
    let mut warn: Vec<String> = Vec::new();
    let mut err: Vec<String> = Vec::new();

    let obj = match cfg.as_object() {
        Some(o) => o,
        None => {
            err.push("配置根节点必须是 JSON 对象".into());
            return (warn, err);
        }
    };

    // ---- 未知顶层键（告警，便于发现拼写错误/过期键）----
    //
    // **2.1.20（A-14 修复：程序自己注入的键被判"未知键"，且保存一次后永久告警）**：
    // 此前 known 集合只取 `default_config()` 的键，而 `migrate_cfg` 会在**运行期**
    // 注入 `rule_local_file` / `rule_sub_file`（还有 `cache_file` 等路径键），
    // `PUT /api/config` 又把 **live cfg 的合并结果**落盘 ⇒ **控制台保存过一次之后**，
    // `config.json` 就永久带着这些键，此后每次 `check-config`（含 install.sh 预检）
    // 都会报"未知配置键 rule_sub_file（将被忽略）" —— 而它正是程序自己写进去的。
    //
    // 现在 known 集合 = `CONFIG_TOP_LEVEL_KEYS`（**规范键集**，与 `/api/config` 的
    // 可写/只读划分**同一份来源**），因此注入键天然在集合内；`default_config()` 的键
    // 也必须是它的子集（另有单测钉死）。
    for k in unknown_top_level_keys(cfg) {
        warn.push(format!("未知配置键 `{k}`（将被忽略；请核对拼写或删除）"));
    }

    // ---- 类型/范围/枚举 + 文档级规则：与启动 / `POST /api/reload` **同一份规则** ----
    //
    // **2.2.1（P2-05）**：不再在这里手写 `dns_port`/`config_version`/`listen`/`api`
    // 四条判据 —— 全部下沉到 `ebpdns_resolver::config::validate_document_errors`，
    // 由 `check-config`、启动路径、`POST /api/reload` 共用（同一份实现 ⇒ 不可能分叉）。
    err.extend(ebpdns_resolver::config::validate_document_errors(cfg));
    // `rpz` 是历史布尔键（不在 validate_write 的集合里：它已无读取点）。
    if let Some(v) = obj.get("rpz") {
        if v_bool(v).is_none() {
            err.push(format!("`rpz` 必须是布尔（true/false），实际为 {v}"));
        }
    }

    // ---- **2.1.18（修复项 20）：语义互斥/风险组合的显式告警** ----
    //
    // 这一组都是"配置合法但语义自相矛盾或高风险"的组合：`check-config` 必须**说出来**，
    // 而不是静默通过（部署代理 E8b/E12 实测的就是"0 条告警"）。
    // 可疑的规则 match（用户实测 `*.3` 这类"纯数字后缀"几乎一定是误操作）。
    if let Some(arr) = obj.get("rules").and_then(Value::as_array) {
        for (i, r) in arr.iter().enumerate() {
            let m = r.get("match").and_then(Value::as_str).unwrap_or("");
            let body = m.trim_start_matches("*.").trim_start_matches('.');
            let suspicious = m.trim().is_empty()
                || body.is_empty()
                || !body.contains('.')
                || body.chars().all(|c| c.is_ascii_digit());
            if suspicious {
                warn.push(format!(
                    "`rules[{i}].match` = {m:?} 可疑：匹配的是**单个标签/纯数字**（如 `*.3`），\
                     通常不会命中任何真实域名。请确认这是有意的（否则删除该规则）"
                ));
            }
        }
    }
    // `ttl_min > 0` 会**抬升**上游 TTL ⇒ 可能向下游提供超过原 TTL 的数据（DNS TTL 契约）。
    //
    // **2.2.5（P2-A10）**：这是**显式配置选择**，不是缺陷/漂移 —— 文案明确标"可忽略"，
    // 避免运维把 `check-config` 的 WARN 当成必须消除的错误（行为不变，仅提示降噪）。
    if let Some(v) = obj.get("ttl_min").and_then(v_f64) {
        if v > 0.0 {
            warn.push(format!(
                "`ttl_min` = {v} > 0：**抬升**上游返回的低 TTL 记录 ⇒ 可能向下游提供\
                 超过上游原 TTL 的数据（与 DNS TTL 契约冲突）。除非确有必要，建议 `ttl_min=0`\
                 。【口径】这是**显式配置选择**：若你确实需要抬高 TTL，本 WARN 可忽略（非缺陷）"
            ));
        }
    }
    // `serve_stale` 的陈旧窗口（同样"超过原 TTL 仍可应答"）。
    if obj.get("serve_stale").and_then(v_bool).unwrap_or(false) {
        let st = obj.get("stale_ttl").and_then(v_f64).unwrap_or(0.0);
        if st > 0.0 {
            warn.push(format!(
                "`serve_stale=true` + `stale_ttl` = {st}s：过期应答在**最长 {st} 秒**内仍会被返回\
                 （服务于下游时**可能超过原 TTL**）。这是有意行为，请确认下游可接受；\
                 计数见 `counters.stale_served`\
                 。【口径】这是**显式配置选择**：生产默认即为此形态，本 WARN 可忽略（非缺陷）"
            ));
        }
    }
    // **2.2.2（P1-02）**：v4 回环 + 显式 v6 通配（`[::]`）⇒ v6 侧对局域网/公网开放
    // （开放解析器/放大面）。**WARN 不阻断**：这是显式配置，用户可能有意双栈。
    if let Some(lo) = obj.get("listen").and_then(Value::as_object) {
        for (v4k, v6k) in [("udp", "udp6"), ("tcp", "tcp6")] {
            let v4_host = lo
                .get(v4k)
                .and_then(Value::as_str)
                .map(|s| parse_listen_cfg(Some(s)).0)
                // 与 `listen_binds` 同口径：键缺失/显式关闭 ⇒ v4 默认 127.0.0.1。
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let v6_wildcard = lo
                .get(v6k)
                .and_then(Value::as_str)
                .map(|s| parse_listen_cfg(Some(s)).0 == "::")
                .unwrap_or(false);
            if v6_wildcard && listen_host_is_loopback(&v4_host) {
                warn.push(format!(
                    "`listen.{v6k}` 显式监听所有 IPv6 接口（[::]），而 `listen.{v4k}` 只绑回环 ⇒ \
                     v6 侧对局域网/公网开放（开放解析器风险）。只需本机服务时把 `{v6k}` 改为 \
                     \"[::1]:<端口>\"；确需双栈则忽略本告警"
                ));
            }
        }
    }
    // 非回环 API 且无 token ⇒ 局域网内任何人可改配置/规则/重启。
    let api_host = obj
        .get("api")
        .and_then(|a| a.get("host"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let api_token = obj
        .get("api")
        .and_then(|a| a.get("token"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let loopback = matches!(api_host, "127.0.0.1" | "::1" | "localhost" | "");
    if !loopback && api_token.trim().is_empty() {
        warn.push(format!(
            "**安全风险**：`api.host` = {api_host:?} 绑定**非回环**地址且 `api.token` 为空 ⇒ \
             同网段任何人都能读取状态、改配置/规则并重启服务。两种正解：\
             ① `api.host` 改回 `127.0.0.1`（推荐，配合本机反代）；② 设置非空 `api.token`"
        ));
    }
    // **2.1.50（阶段 2）**：`cache_partitions` 键已随 `partitioned` 策略一起删除
    // ⇒ 它已不在 `CONFIG_TOP_LEVEL_KEYS` 里，旧配置里残留时由上面的「未知配置键」
    // 告警统一覆盖（**忽略，不影响启动**），不再单独判 ERROR。

    // ---- 枚举 ----
    if let Some(p) = obj.get("cache_policy").and_then(Value::as_str) {
        let n = p.trim().to_ascii_lowercase();
        // **2.1.50（阶段 2）**：`tinylfu` / `partitioned` 的"已移除"错误由
        // `validate_write`（上面的共用规则）给出 —— 这里只兜"完全未知的值"，
        // 避免同一件事在 `check-config` 输出里出现两条。
        if !matches!(
            n.as_str(),
            "lru"
                | "s3fifo"
                | "s3-fifo"
                | "tinylfu"
                | "w-tinylfu"
                | "wtinylfu"
                | "partitioned"
                | "partition"
        ) {
            err.push(format!(
                "`cache_policy` = {p:?} 不是合法值（允许: s3fifo | lru）"
            ));
        }
    }
    // ---- schema 版本（ERROR 判据已下沉到 validate_document_errors；这里只保留提示）----
    if obj.get("config_version").and_then(v_u64).is_none() {
        warn.push(format!(
            "缺少 `config_version`：按旧版本 {LEGACY_CONFIG_VERSION} 处理并由 migrate_cfg 迁移"
        ));
    }

    // ---- 上游条目最小形状 ----
    // **2.1.18（修复项 7）**：结构/端口/协议校验已下沉到
    // `ebpdns_resolver::config::validate_write`（与 `PUT /api/config` 同一判据）。
    // 这里只把"缺失 id/proto/host"降级为**告警**（离线校验更宽容：运行时会兜底，
    // 而写路径靠 `upstreams_create/update` 的另一套必填校验拒绝）。
    if let Some(ups) = obj.get("upstreams").and_then(Value::as_array) {
        for (i, u) in ups.iter().enumerate() {
            for k in ["id", "proto", "host"] {
                if u.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    warn.push(format!(
                        "`upstreams[{i}].{k}` 缺失或为空（该上游可能无法使用）"
                    ));
                }
            }
        }
    }
    (warn, err)
}

/// **2.2.4（P2-A）**：`host` 是否为**域名**（非 IP 字面量、非空、至少含一个点）。
///
/// 只用于"缺 proto 时是否可推断 DoH"：IP 字面量既可能是明文 UDP/TCP，也可能是
/// DoH（IP + SNI），无法仅凭它判定 ⇒ 不算 DoH 特征；FQDN 则按 DoH 端点优先处理
/// （旧配置里明文上游通常写 IP 或显式 `port=53`，DoH 上游通常写域名 + URL 路径）。
/// 单标签主机名（`localhost`、容器短名）不算 —— 它们几乎只用于内网明文 DNS。
fn host_is_fqdn(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    !h.is_empty()
        && h.contains('.')
        && !h.starts_with('[')
        && h.parse::<std::net::IpAddr>().is_err()
        && h.parse::<std::net::Ipv6Addr>().is_err()
}

/// `url` 是否携带**非空路径**（2.2.4/P2-A：任意 DoH 路径，不再只认 `/dns-query`）。
///
/// `url` 是 DoH/DoH3 专有字段，明文 UDP/TCP 上游不需要路径。支持旧配置的三种写法：
/// `/dns-query`、`/任意自定义路径`、`https://host[:port]/path`。只认 `http(s)://`
/// 绝对 URL；URL 里 host 后没有 `/`（如 `https://dns.google`）不算路径 —— 交给
/// host/端口判据。
fn url_has_doh_path(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() {
        return false;
    }
    if let Some(rest) = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
    {
        // authority 结束于第一个 '/'（`?`/`#` 之前没有 '/' ⇒ 无路径）。
        return rest.contains('/');
    }
    if u.contains("://") {
        return false; // 非 http(s) scheme 不当作 DoH 端点
    }
    u.starts_with('/')
}

/// 从 `url`（绝对 URL / 相对路径 / 裸 host）里取 host 部分并判断是否为 FQDN。
fn url_host_is_fqdn(url: &str) -> bool {
    let u = url.trim();
    let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
    if rest.starts_with('/') {
        return false; // 纯路径，没有 host
    }
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    if hostport.starts_with('[') {
        return false; // IPv6 字面量
    }
    let host = hostport
        .rsplit_once(':')
        .map(|(h, _)| h)
        .filter(|h| !h.is_empty())
        .unwrap_or(hostport);
    host_is_fqdn(host)
}

/// **2.2.4（P2-A）**：缺 `proto` 时推断 `doh` 的证据；`None` = 无法判定（调用方跳过+WARN）。
///
/// 判据按证据强度排序（任一成立）：
/// * `url` 带**任意非空路径**（`/dns-query`、`/custom`、`https://host/doh`）——
///   明文 UDP/TCP 上游不需要 URL 路径；**这是最强证据**，即使端口不是 443 也认；
/// * `port == 443`（HTTPS 端口）；
/// * `host`/`addr` 是 FQDN 且**未显式写非 443 端口** —— 旧 DoH 条目常只写
///   `dns.google`，而明文条目通常写 IP 或 `port=53`。
///
/// **边界（不得误判明文）**：显式 `port=53`（或其它非 443 端口）且没有 URL 路径时，
/// 即使 host 是域名也**不**推断 DoH（同一个域名同样可以跑明文 53）⇒ 跳过 + WARN。
fn doh_inference_reason(uo: &serde_json::Map<String, Value>) -> Option<&'static str> {
    let url = uo
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if url_has_doh_path(url) {
        return Some("url 带 DoH 路径");
    }
    let port = uo.get("port").and_then(Value::as_u64);
    if port == Some(443) {
        return Some("port=443");
    }
    if matches!(port, Some(p) if p != 443) {
        return None;
    }
    let host = uo
        .get("host")
        .and_then(Value::as_str)
        .or_else(|| uo.get("addr").and_then(Value::as_str))
        .map(str::trim)
        .unwrap_or("");
    if !host.is_empty() && host_is_fqdn(host) {
        return Some("host 为域名");
    }
    if url_host_is_fqdn(url) {
        return Some("url host 为域名");
    }
    None
}

/// **2.2.2（P2-04）**：旧配置上游兼容（仅**启动路径**使用，`check-config` 不调用）。
///
/// 2.2.1 把 `upstreams[].id/proto/host` 从"离线 WARN"升格为硬错误 ⇒ 历史/手写不完整
/// 条目升级后直接 `exit 2` 起不来。但 `apply_cfg`（真正决定跑什么上游）本来就有旧版
/// 默认：**id 缺省 = host、proto 缺省 = "udp"**、host 为空则跳过。因此兼容路径按同一
/// 语义**补全**（而不是粗暴删条目），并逐条 WARN：
///
/// * 缺 `id` ⇒ 用 `host` 补（重名时追加 `-2`/`-3`）；
/// * 缺 `proto` ⇒ **只有明确的 DoH 特征才补 `"doh"`**（`url` 带任意非空路径、端口
///   443、`host`/`addr` 为 FQDN 且未显式写非 443 端口）；否则**跳过该条 + WARN**
///   （2.2.3/P2-A：不再默认 `udp`，因为把一个 DoH 端点静默补成明文 udp 是安全降级，
///   而把一个普通 UDP 端点补成 doh 则是必然连接失败 —— 两者都不该猜；2.2.4 起
///   `url` 不再只认 `/dns-query`，且 `port=53` 等显式明文端口不再推断 DoH）；
/// * 缺 `host`/`addr` ⇒ 无法使用 ⇒ 跳过该条；
/// * 补全后若仍有**其它**校验错误，或全部条目都不可用 ⇒ 不做兼容（保持 fail-closed，
///   绝不把别的错误一起静默吞掉）。
///
/// 磁盘配置**不会被本函数改写**；`check-config` 不经过这里，仍按原判据 ERROR。
fn legacy_upstream_compat(cfg: &mut Value) -> Vec<String> {
    let Some(list) = cfg.get("upstreams").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut used_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut kept: Vec<Value> = Vec::with_capacity(list.len());
    for (i, u) in list.iter().enumerate() {
        let Some(obj) = u.as_object() else {
            warnings.push(format!(
                "旧配置兼容（P2-04）：`upstreams[{i}]` 不是对象，启动时已跳过（磁盘配置不改动；`check-config` 仍会报 ERROR）"
            ));
            continue;
        };
        let mut uo = obj.clone();
        let host = uo
            .get("host")
            .and_then(Value::as_str)
            .or_else(|| uo.get("addr").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        if host.is_empty() {
            warnings.push(format!(
                "旧配置兼容（P2-04）：`upstreams[{i}]` 缺 host/addr，无法使用，启动时已跳过（磁盘配置不改动；`check-config` 仍会报 ERROR）"
            ));
            continue;
        }
        let mut fixed: Vec<String> = Vec::new();
        let mut id = uo
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if id.is_none() {
            let mut cand = host.clone();
            let mut n = 2usize;
            while used_ids.contains(&cand) {
                cand = format!("{host}-{n}");
                n += 1;
            }
            uo.insert("id".into(), Value::String(cand.clone()));
            id = Some(cand);
            fixed.push("id".to_string());
        }
        if let Some(id) = id {
            used_ids.insert(id);
        }
        let has_proto = uo
            .get("proto")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_proto {
            // **2.2.4（P2-A）**：不再默认 `udp`。只有**明确 DoH 特征**才补 `doh`：
            //   * `url` 带任意非空 DoH 路径（不再只认 `/dns-query`）；
            //   * 端口 443；
            //   * `host`/`addr` 是 FQDN 且未显式写非 443 端口。
            // 都没有 ⇒ 无法可靠判定明文 udp 还是 DoH ⇒ **跳过该条并 WARN**。
            // 这样既不会把 DoH 端点静默降级成明文，也不会把普通 UDP 端点猜成 DoH。
            let Some(reason) = doh_inference_reason(&uo) else {
                let port_note = match uo.get("port").and_then(Value::as_u64) {
                    Some(p) if p != 443 => format!("，且显式 port={p}（明文端口）"),
                    _ => String::new(),
                };
                warnings.push(format!(
                    "旧配置兼容（P2-A）：`upstreams[{i}]` 缺 proto，且无明确 DoH 特征\
                     （url 无路径 / 非 443 / host 非域名{port_note}）⇒ 启动时已**跳过**该条\
                     （磁盘配置不改动；`check-config` 仍会报 ERROR）。请显式补 `proto`\
                     （udp/tcp/doh/doh3）后重启"
                ));
                continue;
            };
            uo.insert("proto".into(), Value::String("doh".into()));
            fixed.push(format!("proto=doh（{reason}）"));
        }
        if !fixed.is_empty() {
            warnings.push(format!(
                "旧配置兼容（P2-A）：`upstreams[{i}]` 缺 {}，启动时已按上下文补全并继续\
                 （磁盘配置不改动）；`ebpdns check-config` 仍会对此报 ERROR，\
                 请补全字段或删除该条",
                fixed.join("/")
            ));
        }
        kept.push(Value::Object(uo));
    }
    if kept.is_empty() || warnings.is_empty() {
        // 全部条目都不可用 ⇒ 没有可服务的上游，保持 fail-closed（交给 validate_schema 报错）。
        return Vec::new();
    }
    let mut candidate = cfg.clone();
    candidate["upstreams"] = Value::Array(kept);
    // 补全后仍有其它校验错误 ⇒ 不做兼容（避免吞掉真实错误）。
    if !validate_schema(&candidate).1.is_empty() {
        return Vec::new();
    }
    *cfg = candidate;
    warnings
}

/// **2.2.9（P1-01/P3-06）/ 2.3.1（P3-05）**：连接层 SSRF 预检命中的单条上游。
#[derive(Debug, Clone)]
struct UpstreamCompatHit {
    index: usize,
    id: String,
    addr: String,
    /// 连接层实际使用的端口（与 `cfg_to_resolver` 的缺省/夹取规则同源）。
    port: u16,
    kind: UpstreamCompatKind,
}

/// 命中类别（决定启动是"内存 overlay 自动兼容"还是"仅 WARN"）。
#[derive(Debug, Clone)]
enum UpstreamCompatKind {
    /// **键缺失** + 私网字面量：允许"仅内存自动兼容"（P2-01）。
    PrivateLiteralMissingKey,
    /// **键缺失** + **本地名**（无点单标签 / `.local` / `.lan` / `.internal` /
    /// `.home.arpa`）解析到私网：**2.3.2（P3-03）** 起重新限定为"仅本地名"才自动兼容。
    ResolvedPrivateMissingKey(Vec<std::net::IpAddr>),
    /// **键缺失** + **公网 FQDN** 解析到私网：**只 WARN，不进入 overlay**。
    ///
    /// **2.3.2（P3-03）**：普通公网域名（如可被外部控制解析结果的 `rebind.example`）
    /// 解析到私网时自动允许会重新打开 DNS rebinding 授权窗口 ⇒ 连接层继续拒绝，
    /// 只提示"如确为内网上游请显式 allow_private_ip=true / 改用固定内网地址"。
    PublicResolvedPrivateMissingKey(Vec<std::net::IpAddr>),
    /// **键缺失** + 主机名无法解析：只 WARN（不阻断启动）。
    UnresolvedMissingKey(String),
    /// 显式 `allow_private_ip=false`：**尊重**，只 WARN「连接层将拒绝」。
    ExplicitDeny {
        resolved_private: Vec<std::net::IpAddr>,
    },
    /// **2.3.0（P3-05）/ 2.3.1（P3-06）**：旧 PUT 遗留的 `host` 内嵌端口
    /// （`1.1.1.1:53` / `name:53`）。启动迁移会**自动归一**（`v3→v4`），此处只是
    /// 未经过迁移的路径（热重载/单测）的兜底：只 WARN，不再当 hostname 做 DNS。
    LegacyHostWithPort { embedded_port: u16 },
}

/// **2.3.2（P2-01）**：连接层按协议使用的**缺省端口**（唯一来源）。
///
/// `doh`/`doh3` = 443、`dot`/`doq` = 853、其它（`udp`/`tcp`）= 53。
///
/// 2.3.1 的 P2-01 根因就是这里分叉过：overlay 的端口键写死缺省 53，而
/// [`cfg_to_resolver`] 对 DoH/DoH3 缺省 443 ⇒ 缺 port 的私网 DoH 上游启动 WARN 说
/// "已建立内存 overlay 自动兼容"，实际 overlay 键 `(host,53)` 与连接层的 `(host,443)`
/// 不相等、不命中，连接层仍拒绝 ⇒ 查询静默 SERVFAIL。现在扫描/overlay/显式键集合/
/// `cfg_to_resolver` **全部**调用本函数，不可能再分叉。
fn default_upstream_port(proto: &str) -> u16 {
    match proto.trim().to_ascii_lowercase().as_str() {
        "doh" | "doh3" => 443,
        "dot" | "doq" => 853,
        _ => 53,
    }
}

/// 连接层使用的上游端口（与 [`cfg_to_resolver`] 的缺省/夹取规则**同源**）。
///
/// **2.3.2（P2-01）**：缺 `port` 时按 `proto` 取 [`default_upstream_port`]（此前固定 53）。
fn upstream_cfg_port(o: &serde_json::Map<String, Value>) -> u16 {
    if let Some(p) = o.get("port").and_then(v_u64) {
        return p.clamp(1, 65_535) as u16;
    }
    let proto = o.get("proto").and_then(Value::as_str).unwrap_or("udp");
    default_upstream_port(proto)
}

/// overlay 的 host 归一：去空白、去 `[]`（v6 字面量），用于大小写不敏感比较。
fn normalize_compat_host(host: &str) -> String {
    host.trim().trim_matches(['[', ']']).trim().to_string()
}

/// **2.3.2（P3-03）/ 2.3.3（P3-02）**：主机名是否属于**本地命名空间**（DNS rebinding 风险可控）。
///
/// 只有本地名才允许"缺键 + 解析到私网 ⇒ 仅内存 overlay 自动兼容"：
/// * 无点单标签（`localhost` / 内网短名 `intranet`）；
/// * `.local`（RFC 6762 mDNS）、`.lan`、`.internal`、`.home.arpa`（RFC 8375）、
///   `.localhost`（**RFC 6761 特殊用途域**，2.3.3 补齐：`dns.localhost` / `app.localhost`）
///   后缀。
///
/// 普通公网 FQDN（`rebind.example` / `dns.example.com`）解析到私网时**只 WARN**、
/// **不 overlay** —— 否则一个可被外部控制解析结果的名字会重新打开 DNS rebinding 授权窗口
/// （攻击者先把它解析到公网通过校验，再改解析到私网获得 `allow_private_ip=true` 的效果）。
/// 判据大小写不敏感，并忽略末尾一个根点（`localhost.`）。
fn is_local_upstream_hostname(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if !h.contains('.') {
        return true; // 无点单标签（含 localhost）。
    }
    // **2.3.3（P3-02）**：`.localhost` 是 RFC 6761 的特殊用途本地域（解析器必须解析到
    // loopback），与 `.local`/`.lan`/`.internal`/`.home.arpa` 同类；漏掉它会把
    // `foo.localhost` 当公网 FQDN ⇒ 只 WARN、不 overlay、连接层拒绝。
    [".local", ".lan", ".internal", ".home.arpa", ".localhost"]
        .iter()
        .any(|suffix| h.ends_with(suffix))
}

/// **2.3.2（P3-03）**：对"缺键 + 解析到私网"的主机名分类（纯函数，便于无 DNS 单测）。
///
/// 本地名 ⇒ [`UpstreamCompatKind::ResolvedPrivateMissingKey`]（进入 overlay）；
/// 其它（公网 FQDN）⇒ [`UpstreamCompatKind::PublicResolvedPrivateMissingKey`]（只 WARN）。
fn classify_resolved_private(host: &str, ips: Vec<std::net::IpAddr>) -> UpstreamCompatKind {
    if is_local_upstream_hostname(host) {
        UpstreamCompatKind::ResolvedPrivateMissingKey(ips)
    } else {
        UpstreamCompatKind::PublicResolvedPrivateMissingKey(ips)
    }
}

/// **2.3.0（P2-01/P3-01/P3-04/P3-05）/ 2.3.1（P3-01/P3-05/P3-06）**：扫描
/// 「enabled 且连接层可能拒绝」的上游，产出**命中清单**。本函数只做判定，
/// **不修改配置**；调用方决定是否建立内存 overlay。
///
/// 语义分类：
/// * **缺 `allow_private_ip` 键 + 私网字面量** → `PrivateLiteralMissingKey`
///   ⇒ 内存 overlay 自动兼容；
/// * **缺键 + 本地名解析到私网** → `ResolvedPrivateMissingKey` ⇒ 仅内存 overlay 自动兼容
///   （`localhost` / 无点单标签 / `.local` / `.lan` / `.internal` / `.home.arpa`）；
/// * **缺键 + 公网 FQDN 解析到私网** → `PublicResolvedPrivateMissingKey` ⇒ **只 WARN、
///   不 overlay**（2.3.2 / P3-03：防 DNS rebinding 授权窗口）；
/// * **显式 `allow_private_ip=false`** → `ExplicitDeny` ⇒ 尊重显式拒绝，只 WARN
///   「连接层将拒绝」，**绝不改成 true**。
///
/// **P3-05**：旧版 PUT 落库的 `host="1.1.1.1:53"` / `"name:53"` 被单独识别为
/// `LegacyHostWithPort`。启动迁移（schema `v3→v4`）会把它归一成 `host`+`port` 并写盘
/// 一次；走到本函数仍未归一的历史路径（热重载/单测）只 WARN 一次，**不再当 hostname
/// 做 DNS**（消除每轮启动/重载的 WARN 噪声）。
///
/// `resolve=false` 时**完全不做 DNS**（热重载/offline 校验路径用它 ⇒ 锁内零 DNS）。
fn scan_upstream_connection_compat(
    cfg: &Value,
    budget: Duration,
    resolve: bool,
) -> Vec<UpstreamCompatHit> {
    let Some(list) = cfg.get("upstreams").and_then(Value::as_array) else {
        return Vec::new();
    };
    // index,id,host,port,explicit_deny
    let mut pending: Vec<(usize, String, String, u16, bool)> = Vec::new();
    let mut hits: Vec<UpstreamCompatHit> = Vec::new();
    for (index, u) in list.iter().enumerate() {
        let Some(o) = u.as_object() else {
            continue;
        };
        if !o.get("enabled").and_then(v_bool).unwrap_or(true) {
            continue; // 禁用条目不参与连接，不告警。
        }
        let explicit = o.get("allow_private_ip").and_then(v_bool);
        if explicit == Some(true) {
            continue; // 用户已显式允许。
        }
        let host_raw = o
            .get("host")
            .and_then(Value::as_str)
            .or_else(|| o.get("addr").and_then(Value::as_str))
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if host_raw.is_empty() {
            continue;
        }
        let id = o
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let port = upstream_cfg_port(o);
        // **P3-05**：旧 `host:port` 形态先识别，避免被当作 hostname 去解析（噪声源）。
        // 注意：必须在去掉 `[]` 之前识别 `[v6]:port`，因此这里用未去括号的原串。
        if let Some((_base, embedded)) = split_legacy_host_port(&host_raw) {
            hits.push(UpstreamCompatHit {
                index,
                id,
                addr: host_raw,
                port,
                kind: UpstreamCompatKind::LegacyHostWithPort {
                    embedded_port: embedded,
                },
            });
            continue;
        }
        let host = host_raw.trim_matches(['[', ']']).to_string();
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if ebpdns_upstream::is_non_global_ip(ip) {
                match explicit {
                    // 显式 false：尊重，只提示连接层会拒绝。
                    Some(false) => hits.push(UpstreamCompatHit {
                        index,
                        id,
                        addr: format!("{ip}"),
                        port,
                        kind: UpstreamCompatKind::ExplicitDeny {
                            resolved_private: vec![ip],
                        },
                    }),
                    // 键缺失：唯一可自动兼容的类别（由调用方建 overlay）。
                    _ => hits.push(UpstreamCompatHit {
                        index,
                        id,
                        addr: format!("{ip}"),
                        port,
                        kind: UpstreamCompatKind::PrivateLiteralMissingKey,
                    }),
                }
            }
            continue;
        }
        // 主机名：只有"键缺失"或"显式 false（用于说明连接层会拒绝）"才值得解析；
        // `resolve=false`（热重载）时一律跳过 —— 本函数此时**没有任何 DNS**。
        if explicit == Some(false) {
            if resolve {
                pending.push((index, id, host, port, true));
            }
            continue;
        }
        if resolve {
            pending.push((index, id, host, port, false));
        }
    }
    if pending.is_empty() {
        hits.sort_by_key(|h| h.index);
        return hits;
    }
    // 主机名并发解析（线程逃生：到预算仍未回 ⇒ Unresolved，启动不被拖死）。
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Result<Vec<std::net::IpAddr>, String>)>();
    let n = pending.len();
    for (index, _id, host, port, _) in &pending {
        let tx = tx.clone();
        let index = *index;
        let host = host.clone();
        let port = *port;
        std::thread::spawn(move || {
            let r = (host.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.map(|a| a.ip()).collect::<Vec<_>>())
                .map_err(|e| e.to_string());
            let _ = tx.send((index, r));
        });
    }
    drop(tx);
    let mut resolved: HashMap<usize, Result<Vec<std::net::IpAddr>, String>> = HashMap::new();
    let deadline = Instant::now() + budget;
    while resolved.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left) {
            Ok((index, r)) => {
                resolved.insert(index, r);
            }
            Err(_) => break,
        }
    }
    for (index, id, host, port, explicit_deny) in pending {
        let addr = host.clone();
        let kind = match resolved.remove(&index) {
            Some(Ok(ips)) => {
                let bad: Vec<std::net::IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| ebpdns_upstream::is_non_global_ip(*ip))
                    .collect();
                if bad.is_empty() {
                    continue;
                }
                if explicit_deny {
                    UpstreamCompatKind::ExplicitDeny {
                        resolved_private: bad,
                    }
                } else {
                    // **2.3.2（P3-03）**：只有本地名才自动兼容（rebinding 窗口可控）；
                    // 公网 FQDN 解析到私网 ⇒ 只 WARN、不 overlay。
                    classify_resolved_private(&host, bad)
                }
            }
            Some(Err(e)) => {
                if explicit_deny {
                    continue; // 显式 false + 解析失败：无需提示（连接层会拒绝，语义已明确）。
                }
                UpstreamCompatKind::UnresolvedMissingKey(e)
            }
            None => {
                if explicit_deny {
                    continue;
                }
                UpstreamCompatKind::UnresolvedMissingKey("解析超时".to_string())
            }
        };
        hits.push(UpstreamCompatHit {
            index,
            id,
            addr,
            port,
            kind,
        });
    }
    hits.sort_by_key(|h| h.index);
    hits
}

impl UpstreamCompatKind {
    fn tag(&self) -> &'static str {
        match self {
            Self::PrivateLiteralMissingKey => "private_literal_missing_key",
            Self::ResolvedPrivateMissingKey(_) => "resolved_private_missing_key",
            Self::PublicResolvedPrivateMissingKey(_) => "public_resolved_private_missing_key",
            Self::UnresolvedMissingKey(_) => "unresolved_missing_key",
            Self::ExplicitDeny { .. } => "explicit_deny",
            Self::LegacyHostWithPort { .. } => "legacy_host_with_port",
        }
    }
}

/// **2.3.0（P2-01）/ 2.3.1（P3-01/P3-05）**：自动兼容的**唯一载体** —— 以
/// `host + port` 为**稳定键**（同时记录扫描时的 id，仅用于日志/去重）。
///
/// 它**不进配置对象**：启动/热重载只把 overlay 应用到 `ResolverConfig`
/// （连接层的 `allow_private_ip`），因此订阅刷新、`PUT /api/config`、`PUT /api/upstreams/*`
/// 都不可能把"缺失键"写成 `true`；磁盘配置逐字节不变。
///
/// **2.3.1（P3-05）**：旧实现以 `upstream.id` 为键 —— ① `insert` 跳过空 id，**无 id** 的
/// 历史上游永远进不了 overlay；② **重复 id** 让"显式键集合"按 id 误伤另一条，连接层
/// 仍然拒绝。现在用连接层的真实目标 `host + port` 命中：无 id（`id` 缺省 = host）、
/// 重复 id（host 不同即不同键）都能兼容且不误伤。`Vec` 而不是 `HashMap`：条数就是
/// 命中上游数（通常 < 10），顺序稳定便于测试。
#[derive(Debug, Default, Clone)]
struct CompatOverlay {
    allow: Vec<CompatAllow>,
}

/// 一条内存兼容授权（`host + port` 为键）。
#[derive(Debug, Clone)]
struct CompatAllow {
    /// 扫描到的 host（已去 `[]`；比较时大小写不敏感）。
    host: String,
    port: u16,
}

impl CompatOverlay {
    fn insert(&mut self, hit: &UpstreamCompatHit) -> bool {
        let host = normalize_compat_host(&hit.addr);
        if host.is_empty() {
            return false;
        }
        if self
            .allow
            .iter()
            .any(|a| a.port == hit.port && a.host.eq_ignore_ascii_case(&host))
        {
            return false; // 同一 host+port 只授权一次。
        }
        self.allow.push(CompatAllow {
            host,
            port: hit.port,
        });
        tracing::debug!(
            upstream = %hit.id,
            host = %hit.addr,
            port = hit.port,
            "内存兼容 overlay 新增条目（不写盘）"
        );
        true
    }

    fn merge(&mut self, other: Self) {
        for a in other.allow {
            if !self
                .allow
                .iter()
                .any(|b| b.port == a.port && b.host.eq_ignore_ascii_case(&a.host))
            {
                self.allow.push(a);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.allow.len()
    }

    /// 只对"键仍缺失 + `host`/`port` 与扫描时一致"的上游放开；显式键（true/false）一律跳过。
    ///
    /// **P3-05**：显式键集合按 `host + port` 收集（不再按 id）—— 同一 `host+port` 只要
    /// 有一条显式键，就整体跳过 overlay（**不覆盖用户显式值**，也不会因重复 id 误伤）。
    fn apply(&self, rc: &mut ResolverConfig, cfg: &Value) -> usize {
        let explicit: std::collections::HashSet<(String, u16)> = cfg
            .get("upstreams")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|u| {
                        let o = u.as_object()?;
                        if !o.contains_key("allow_private_ip") {
                            return None;
                        }
                        let host = o
                            .get("host")
                            .and_then(Value::as_str)
                            .or_else(|| o.get("addr").and_then(Value::as_str))?;
                        Some((normalize_compat_host(host), upstream_cfg_port(o)))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut n = 0usize;
        for u in rc.upstreams.iter_mut() {
            if u.allow_private_ip {
                continue;
            }
            let host = normalize_compat_host(&u.host);
            if explicit.contains(&(host.clone(), u.port)) {
                continue;
            }
            if self
                .allow
                .iter()
                .any(|a| a.port == u.port && a.host.eq_ignore_ascii_case(&host))
            {
                u.allow_private_ip = true;
                n += 1;
            }
        }
        n
    }
}

/// 从命中清单构造 overlay：**只有**两类"缺键"命中进入 ——
/// ① 私网字面量（P2-01）；② **本地名**解析到私网（2.3.2 / P3-03：公网 FQDN 只 WARN）。
/// 显式 `allow_private_ip=false`、"公网 FQDN 解析到私网"与"解析失败/超时"永远不进入。
fn build_compat_overlay(hits: &[UpstreamCompatHit]) -> CompatOverlay {
    let mut o = CompatOverlay::default();
    for h in hits {
        if matches!(
            h.kind,
            UpstreamCompatKind::PrivateLiteralMissingKey
                | UpstreamCompatKind::ResolvedPrivateMissingKey(_)
        ) {
            o.insert(h);
        }
    }
    o
}

/// 进程内只告警一次（同一 `(类别,id,addr)` 不因热重载/订阅刷新重复刷屏）。
fn warn_once(key: String, f: impl FnOnce()) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let m = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    if g.insert(key) {
        drop(g);
        f();
    }
}

/// 逐条 WARN（去重）+ 汇总计数。**不修改 cfg**。
fn log_compat_hits(hits: &[UpstreamCompatHit]) {
    for hit in hits {
        let key = format!("{}:{}:{}", hit.kind.tag(), hit.id, hit.addr);
        match &hit.kind {
            UpstreamCompatKind::PrivateLiteralMissingKey => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    addr = %hit.addr,
                    compat = "private_literal_overlay",
                    "内网/私网上游缺 `allow_private_ip` 键：2.3.0 仅在**内存 overlay** 中为**该上游**\
                     自动允许（不写盘、不进入可持久化配置）。迁移建议：在 config.json 的该上游显式补 \
                     \"allow_private_ip\": true 后重启；不需要内网上游请改回公网地址"
                );
            }),
            UpstreamCompatKind::ResolvedPrivateMissingKey(ips) => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    addr = %hit.addr,
                    resolved = ?ips,
                    compat = "resolved_private_overlay",
                    "上游**本地名**解析到内网/保留地址且缺 `allow_private_ip` 键：2.3.2 起仅对本地名\
                     （无点单标签 / .local / .lan / .internal / .home.arpa；**2.3.3 起含 RFC 6761 的 \
                     .localhost**）保留**内存 overlay** 自动兼容（不写盘、不进入可持久化配置），\
                     避免 2.2.9 旧配置升级后静默 SERVFAIL。公网 FQDN 解析到私网不再自动兼容\
                     （防 DNS rebinding）；如需保留请显式设置 \"allow_private_ip\": true，\
                     或显式 false 关闭自动兼容"
                );
            }),
            UpstreamCompatKind::PublicResolvedPrivateMissingKey(ips) => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    addr = %hit.addr,
                    resolved = ?ips,
                    compat = "public_resolved_private_warn_only",
                    "上游**公网 FQDN** 解析到内网/保留地址且缺 `allow_private_ip` 键：2.3.2 起\
                     **只 WARN、不建立内存 overlay**（防 DNS rebinding 授权窗口），连接层将拒绝\
                     该上游；如确为内网上游请显式设置 \"allow_private_ip\": true（并确认该名字\
                     的解析结果不可被外部控制），否则改用固定内网地址"
                );
            }),
            UpstreamCompatKind::UnresolvedMissingKey(e) => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    addr = %hit.addr,
                    error = %e,
                    "上游主机名当前无法解析：启动不阻断（连接层会在每次查询时重新解析）；\
                     若解析到内网将被拒绝（不会自动允许）。若这是内网上游请显式设置 \
                     allow_private_ip=true；DNS 临时故障下要写入/校验可通过 allow_unresolved 或 \
                     `check-config --offline`"
                );
            }),
            UpstreamCompatKind::ExplicitDeny { resolved_private } => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    addr = %hit.addr,
                    resolved = ?resolved_private,
                    "上游**显式**设置 allow_private_ip=false：已尊重显式拒绝，连接层将拒绝该\
                     内网/保留地址上游（2.3.1 不会自动改为 true，也不会写盘）"
                );
            }),
            UpstreamCompatKind::LegacyHostWithPort { embedded_port } => warn_once(key, || {
                tracing::warn!(
                    upstream = %hit.id,
                    host = %hit.addr,
                    embedded_port,
                    "上游 host 是旧版 PUT 遗留的 \"host:port\" 形态（连接层无法解析）：已跳过对该串的 \
                     DNS 解析以避免重复 WARN。请用 PUT /api/upstreams/{{id}} 的 addr 归一回 host+port\
                     （或直接编辑配置）"
                );
            }),
        }
    }
    let n = hits
        .iter()
        .filter(|h| {
            matches!(
                h.kind,
                UpstreamCompatKind::PrivateLiteralMissingKey
                    | UpstreamCompatKind::ResolvedPrivateMissingKey(_)
            )
        })
        .count();
    if n > 0 {
        warn_once("compat_aggregate".to_string(), || {
            tracing::warn!(
                compat_private_upstreams = n,
                "已为 {} 个「缺 allow_private_ip 键 + 私网（字面量或解析结果）」上游建立\
                 **内存 overlay**（仅 ResolverConfig 生效；磁盘配置未改动，显式 false 不在其中）",
                n
            );
        });
    }
}

/// **2.3.0（P3-05）**：识别旧 `host:port`（IPv4/hostname:port、[v6]:port）。
///
/// 返回 `Some((base, port))` 仅当**整串不是合法 IP 字面量**且尾部是 1..=65535 的数字。
/// 纯 IPv6（多个冒号）与纯 IP 不算。
fn split_legacy_host_port(host: &str) -> Option<(String, u16)> {
    let h = host.trim();
    if let Some(rest) = h.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let tail = rest[end + 1..].strip_prefix(':')?;
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        let p: u16 = tail.parse().ok()?;
        return (p > 0).then(|| (inner.to_string(), p));
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if h.matches(':').count() != 1 {
        return None;
    }
    let (base, tail) = h.rsplit_once(':')?;
    if base.is_empty() || tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p: u16 = tail.parse().ok()?;
    (p > 0).then(|| (base.to_string(), p))
}

/// **2.3.0（P3-03）**：从配置读取 NAT64 前缀（缺省 = well-known 一条）。
fn nat64_prefixes_from_cfg(cfg: &Value) -> Vec<String> {
    cfg.get("nat64_prefixes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["64:ff9b::/96".to_string()])
}

/// **2.3.0（P3-03）**：把配置里的 NAT64 前缀下发到连接层判据（启动/热重载/校验共用）。
fn apply_nat64_prefixes(cfg: &Value) -> Result<(), String> {
    let list = nat64_prefixes_from_cfg(cfg);
    ebpdns_upstream::set_nat64_prefixes(&list)?;
    Ok(())
}

/// **2.3.0（P3-04/P3-06）**：`check-config` 的「连接层会拒绝 / 需显式迁移」逐条 WARN。
///
/// `offline=true` 时**跳过主机名 DNS**（只做字面量/IP/旧 host:port 判定），
/// 让离线/断网/DNS 故障环境下的 `check-config` 不会变慢或产生随网络变化的告警。
fn check_config_connection_warns(cfg: &Value, offline: bool) -> Vec<String> {
    let hits = scan_upstream_connection_compat(
        cfg,
        Duration::from_millis(if offline { 0 } else { 1_500 }),
        !offline,
    );
    let mut out: Vec<String> = hits
        .into_iter()
        .map(|h| match h.kind {
            UpstreamCompatKind::PrivateLiteralMissingKey => format!(
                "上游 `{}`（{}）是内网/保留地址且缺 `allow_private_ip` 键：启动会**仅内存**\
                 自动兼容（磁盘不变）。如为有意配置，请显式补 \"allow_private_ip\": true 持久化；\
                 否则连接层会拒绝该上游",
                h.id, h.addr
            ),
            UpstreamCompatKind::ResolvedPrivateMissingKey(ips) => format!(
                "上游 `{}`（{}）是**本地名**且解析到内网/保留地址 {:?}、缺 `allow_private_ip` 键：\
                 2.3.2 起**启动会仅内存自动兼容**（不写盘），因此升级后不会静默 SERVFAIL；\
                 **2.3.3 起本地名含 RFC 6761 的 `.localhost`**（如 `dns.localhost`）；\
                 如需持久化请显式补 \"allow_private_ip\": true；若该名字的解析结果可被外部控制，\
                 请显式补 false 关闭自动兼容",
                h.id, h.addr, ips
            ),
            UpstreamCompatKind::PublicResolvedPrivateMissingKey(ips) => format!(
                "上游 `{}`（{}）是**公网 FQDN** 但解析到内网/保留地址 {:?}：2.3.2 起**只 WARN、\
                 不建立内存 overlay**（防 DNS rebinding 授权窗口），**连接层将拒绝**该上游；\
                 如确为内网上游请显式补 \"allow_private_ip\": true，否则改用固定内网地址",
                h.id, h.addr, ips
            ),
            UpstreamCompatKind::UnresolvedMissingKey(e) => format!(
                "上游 `{}`（{}）主机名无法解析（{e}）：无法预检 SSRF；启动不阻断，但连接层\
                 运行时若解析到内网会拒绝 —— 内网上游请显式设置 `allow_private_ip=true`；\
                 DNS 临时故障可用 `check-config --offline` 跳过本项",
                h.id, h.addr
            ),
            UpstreamCompatKind::ExplicitDeny { resolved_private } => format!(
                "上游 `{}`（{}）显式 `allow_private_ip=false`（解析到内网/保留 {:?}）：\
                 已尊重显式拒绝，**连接层将拒绝**该上游（不会自动改为 true）",
                h.id, h.addr, resolved_private
            ),
            UpstreamCompatKind::LegacyHostWithPort { embedded_port } => format!(
                "上游 `{}` 的 host={:?} 含内嵌端口 :{embedded_port}（旧版 PUT 遗留）：\
                 连接层会把它当 hostname 解析失败；请用 PUT /api/upstreams/{} 的 addr 归一回 \
                 host+port，或编辑配置",
                h.id, h.addr, h.id
            ),
        })
        .collect();
    if offline {
        out.push(
            "check-config --offline：已跳过主机名 DNS 预检（仅做字面量/IP/旧 host:port 判定）"
                .to_string(),
        );
    }
    out
}

/// **2.1.16（修复项 6）**：`ebpdns check-config` 的实现。返回进程退出码。
///
/// **2.3.0（P3-04）**：`offline=true` 时跳过主机名 DNS 预检（`check-config --offline`）。
fn run_check_config(path: Option<&std::path::Path>, offline: bool) -> i32 {
    let p = resolve_cfg_path(path);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR: 无法读取配置 {}: {e}", p.display());
            return 2;
        }
    };
    let mut cfg: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: 配置 {} 不是合法 JSON: {e}", p.display());
            return 2;
        }
    };
    // **2.1.22**：离线校验**不删** `config.json.rules`（没有 `state/` 安放它），
    // 因此这里传 `state_dir = None` —— 见 `migrate_schema_at` 的文档。
    let (from, steps) = migrate_schema_at(&mut cfg, None);
    let (warn, err) = validate_schema(&cfg);
    // **2.3.0（P3-03）**：按配置下发 NAT64 前缀，使连接层判据（`is_non_global_ip`）
    // 在本次校验里与运行期一致；非法值已由 `validate_schema` 报 ERROR。
    let _ = apply_nat64_prefixes(&cfg);
    // **2.2.9（P3-06）/ 2.3.0（P3-04）**：连接层会拒绝的上游逐条 WARN（可 --offline 跳过 DNS）。
    let mut warn = warn;
    warn.extend(check_config_connection_warns(&cfg, offline));
    for s in &steps {
        // **2.3.3（P3-03）**：v4 残留形态的归一不是版本迁移，不打印 "v4 → v4"。
        if from < CURRENT_CONFIG_VERSION {
            println!("MIGRATE: v{from} → v{CURRENT_CONFIG_VERSION}: {s}");
        } else {
            println!("MIGRATE: {s}");
        }
    }
    for w in &warn {
        eprintln!("WARN: {w}");
    }
    for e in &err {
        eprintln!("ERROR: {e}");
    }
    let ver = cfg
        .get("config_version")
        .and_then(v_u64)
        .unwrap_or(LEGACY_CONFIG_VERSION as u64);
    // **2.1.22（验收要求：`check-config` 输出一行提示）**：规则真源的位置与形态。
    println!("{}", rules_source_hint(&p, &cfg));
    if err.is_empty() {
        println!(
            "config OK (version {ver}) — {} 条告警，0 条错误",
            warn.len()
        );
        0
    } else {
        eprintln!("config INVALID (version {ver}) — {} 条错误", err.len());
        2
    }
}

/// **2.1.22**：`check-config` / `migrate-config` 的**一行**规则真源提示。
///
/// 内容必须能回答运维最常问的两个问题：
/// ① 规则到底存在哪个文件？② 配置里如果也有一份 `rules`，谁说了算？
pub fn rules_source_hint(cfg_path: &std::path::Path, cfg: &Value) -> String {
    let dir = main_state::resolve_state_dir(cfg);
    let auth = main_state::rules_source_path(&dir);
    let n = rules_count_in_file(&auth);
    let shadow_n = cfg
        .get("rules")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let mirror = cfg
        .get("rule_local_file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            ebpdns_rules::load::local_rules_path(cfg_path)
                .display()
                .to_string()
        });
    format!(
        "STATE: 规则唯一真源 = {}（state_dir={}，含 {} 条）；镜像/发现路径 = {}；\
         `config.json.rules` = {} 条{}",
        auth.display(),
        dir.display(),
        n,
        mirror,
        shadow_n,
        if shadow_n > 0 {
            "（**仅供参考**：2.1.22 起它以真源为准，真源存在时该键不会被读取）"
        } else {
            ""
        }
    )
}

/// 只读地数一个规则文件里的条数（不存在/不可解析 ⇒ 0）。
fn rules_count_in_file(p: &std::path::Path) -> usize {
    std::fs::read(p)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|v| match v {
            Value::Array(a) => a.len(),
            other => other
                .get("rules")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0),
        })
        .unwrap_or(0)
}

/// 配置路径：显式给出则用之，否则 `/etc/ebpdns/config.json`。
fn resolve_cfg_path(path: Option<&std::path::Path>) -> PathBuf {
    path.map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/etc/ebpdns/config.json"))
}

/// **2.1.18（修复项 1②）**：`default_config()` 里有而 `cfg` 里缺的**顶层键**
/// （= 本版本相对该配置文件"新增的键"）。
///
/// 这是 install.sh 打印"缺少多少 2.1.19 新键"的**唯一**判据来源：
/// 键表就是 `default_config()` 本身，不存在第二份副本可以漂移。
/// 只比较**顶层**键的存在性（不比较值的类型/取值 —— 那些由 `validate_schema` 负责）。
///
/// **[2.1.23 / DEF-222-06] 排除"镜像键"**：`default_config()` 里有 `"rules": []`
/// （出厂模板带一个空数组），但 2.1.22 的 2→3 迁移**故意删除** `config.json.rules`。
/// 2.1.22 里补键发生在迁移**之前**，于是两次 `migrate-config` 会得到不同结果：
/// 第一次删掉 `rules`，第二次又把它当"缺失键"补回空数组 ⇒ **非幂等**
/// （与"`config.json` 不再携带 `rules` 镜像键"这条 KNOWN DIFF 直接矛盾）。
///
/// 现在把 `rules` 从**补键对照集**里排除：它已由真源（`state/rules.json`）承担
/// （见 [`crate::main_state::migrate_legacy_rules`]），不再是"配置顶层键"。
fn missing_default_keys(cfg: &Value) -> Vec<String> {
    /// **不参与补键**的键（由真源/运行期注入管理；补回它们会造成非幂等或语义漂移）。
    ///
    /// * `rules`：2.1.22 起唯一真源是 `state/rules.json`，`config.json.rules` 是**被删除的**
    ///   镜像键（2→3 迁移的减法步骤）；
    /// * `rule_local_file` / `rule_sub_file`：**运行期注入**（`migrate_cfg` 按 `config.json`
    ///   同目录推导），写进文件会把安装机路径固化。
    const NOT_A_MISSING_KEY: &[&str] = &["rules", "rule_local_file", "rule_sub_file"];
    let dft = default_config();
    let (Some(dst), Some(src)) = (cfg.as_object(), dft.as_object()) else {
        return Vec::new();
    };
    let mut missing: Vec<String> = src
        .keys()
        .filter(|k| !dst.contains_key(k.as_str()))
        .filter(|k| !NOT_A_MISSING_KEY.contains(&k.as_str()))
        .cloned()
        .collect();
    missing.sort_unstable();
    missing
}

/* ---------- 2.1.24：`migrate-config` / `--export-legacy` 的退出码常量 ---------- */

/// 完成（含"无缺失键"的 no-op 与 `--dry-run`）。
pub const MIGRATE_RC_OK: i32 = 0;
/// 文件系统/备份/写回失败。
pub const MIGRATE_RC_IO: i32 = 1;
/// 配置不可迁移（不是合法 JSON 对象 / 迁移后仍有错误 / `--check-only` 校验失败）。
pub const MIGRATE_RC_CONFIG: i32 = 2;
/// **未落盘**：既没有 `--state-dir`、配置里也没有 `state_dir` ⇒ 只做只读报告。
///
/// 为什么必须与 `1` 区分：2.1.23 在这条路径上**回落到生产默认路径**
/// `/var/lib/ebpdns/state` 并真的去写规则真源 + 重锚（撞上运行中实例的锁后报 `rc=1`，
/// 看起来像"IO 失败"，实际是"配置已写回、提交点未更新"）。
pub const MIGRATE_RC_NO_STATE_DIR: i32 = 3;
/// **配置已写回、但提交点未更新**：重锚失败（最常见原因 = 服务在运行、持有 `state/.lock`）。
pub const MIGRATE_RC_WRITTEN_NOT_REANCHORED: i32 = 4;

/// `migrate-config` / `--export-legacy` 用哪个 `state/` 目录，以及**凭什么**。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrateStateDirSource {
    /// 显式 `--state-dir`。
    Cli,
    /// 配置文件里的 `state_dir`（非空字符串）。
    Config,
    /// 环境变量 `EBPDNS_STATE_DIR`（非空）。
    Env,
}

/// 解析离线迁移要用的 `state/` 目录 —— **绝不返回默认值**（**2.1.24 / P1-3d**）。
///
/// # 为什么不能复用 `main_state::resolve_state_dir`
///
/// 那条路径的最后一档是 [`main_state::DEFAULT_STATE_DIR`]（`/var/lib/ebpdns/state`，
/// **生产路径**），而离线迁移会**往里写**规则真源 `rules.json` 并重锚提交点。
/// 2.1.23 的实测事故正是这一档：一份**没有** `state_dir` 的 2.1.22-era 配置被
/// "只做加法"补上默认值 ⇒ `migrate-config` **真的**去读了生产状态目录、把测试规则
/// 写进生产真源，并在重锚时撞上运行中实例的 `flock` ⇒ 打印
/// `ERROR: 重新锚定失败：lock held by pid=…`、`rc=1`，而**配置已经写回**
/// （`install.sh --migrate-config` 因此对这类配置**必失败**，且失败原因被误判成 IO）。
///
/// # 判据
///
/// 与 `resolve_state_dir_checked` **同优先级**，只把"默认档"换成 `None`：
/// `--state-dir` > `cfg["state_dir"]`（非空） > `EBPDNS_STATE_DIR`（非空） > **`None`**。
///
/// `None` ⇒ 调用方**只做只读报告**（[`MIGRATE_RC_NO_STATE_DIR`]），一个字节都不写。
pub fn migrate_state_dir(
    cfg: &Value,
    cli: Option<&std::path::Path>,
    env: Option<&str>,
) -> Option<(PathBuf, MigrateStateDirSource)> {
    if let Some(p) = cli.filter(|p| !p.as_os_str().is_empty()) {
        return Some((p.to_path_buf(), MigrateStateDirSource::Cli));
    }
    if let Some(s) = cfg
        .get("state_dir")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some((PathBuf::from(s), MigrateStateDirSource::Config));
    }
    if let Some(s) = env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((PathBuf::from(s), MigrateStateDirSource::Env));
    }
    None
}

/// **2.1.18（修复项 1②）**：`ebpdns migrate-config` 的实现。返回进程退出码
/// （语义见 [`Cmd::MigrateConfig`] 的文档；2.1.24 起有 `3` / `4` 两个新码）。
fn run_migrate_config(
    path: Option<&std::path::Path>,
    dry_run: bool,
    check_only: bool,
    export_legacy: bool,
    allow_shared_state_dir: bool,
    cli_state_dir: Option<&std::path::Path>,
    env_state_dir: Option<&str>,
) -> i32 {
    if check_only {
        // 只做校验：与 `check-config` **完全同一条代码路径**（不重复实现）。
        return run_check_config(path, false);
    }
    let p = resolve_cfg_path(path);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR: 无法读取配置 {}: {e}", p.display());
            return MIGRATE_RC_IO;
        }
    };
    let mut cfg: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: 配置 {} 不是合法 JSON: {e}", p.display());
            eprintln!("（未改动任何文件；请先修好 JSON 再跑 migrate-config）");
            return MIGRATE_RC_CONFIG;
        }
    };
    if !cfg.is_object() {
        eprintln!(
            "ERROR: 配置 {} 根节点必须是 JSON 对象（未改动任何文件）",
            p.display()
        );
        return MIGRATE_RC_CONFIG;
    }

    // ---- **2.1.24**：先定 `state/` 目录来源（**必须在补默认键之前**取）----
    //
    // 顺序很关键：下面的"只做加法"会把 `state_dir` 补成 `default_config()` 里的值
    // （= 生产路径），一旦补完再判断，就永远看不出"配置本来没有 state_dir"这件事
    // —— 那正是 2.1.23 事故的形状。
    let chosen = migrate_state_dir(&cfg, cli_state_dir, env_state_dir);
    // 配置里**原本**就有 `state_dir` 吗（补键之前）？
    let cfg_had_state_dir = cfg
        .get("state_dir")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    // 没有可用的状态目录 ⇒ **只读报告模式**：强制 dry-run，且迁移走
    // "无 state_dir" 的无损口径（不导入规则、不删 `config.json.rules` 镜像键）。
    let report_only = chosen.is_none();
    if report_only {
        eprintln!(
            "WARN: 既没有 `--state-dir`，配置 {} 里也没有 `state_dir` ⇒ \
             **只做只读报告，不改动任何文件**。",
            p.display()
        );
        eprintln!(
            "      理由：离线迁移要向 `state/` 写入规则真源并重锚提交点；没有显式目录时\
             **绝不能**默认落到生产路径 `{}`。",
            crate::main_state::DEFAULT_STATE_DIR
        );
        eprintln!(
            "      请显式给出目录后重跑：ebpdns migrate-config --config {} --state-dir <专用目录>",
            p.display()
        );
        eprintln!("      （隔离/审查实例请务必用专用目录；这与 `run` 的 fail-closed 口径一致。）");
    }
    let effective_dry_run = dry_run || report_only;

    // ---- **2.1.22：`--export-legacy`（3 → 2 回退）走完全独立的一条路径** ----
    //
    // 与迁移方向相反：把 `state/rules.json`（真源）**逐字节**导出回
    // `config.json.rules`，并把 `config_version` 降回 2 ⇒ 2.1.21 二进制能读。
    if export_legacy {
        let Some((dir, src)) = chosen.as_ref() else {
            eprintln!(
                "export-legacy: 未执行（没有可用的 `state/` 目录；**未改动任何文件**）。\
                 请显式给出：ebpdns migrate-config --export-legacy --config {} --state-dir <专用目录>",
                p.display()
            );
            return MIGRATE_RC_NO_STATE_DIR;
        };
        println!(
            "EXPORT-LEGACY-SUMMARY state_dir_source: {}",
            migrate_state_dir_source_label(*src)
        );
        return match main_state::export_legacy(&p, dir) {
            Ok((n, bak, ts)) => {
                println!(
                    "EXPORT-LEGACY-SUMMARY rules={n} config_version=2 state_dir={} backup={}",
                    dir.display(),
                    bak.display()
                );
                println!(
                    "export-legacy：已把 {} 条规则从真源 {} 导出回 {}（**逐字节原样**，\
                     顺带把 config_version 降回 2）；原文件备份在 {}（ts={ts}）",
                    n,
                    main_state::rules_source_path(dir).display(),
                    p.display(),
                    bak.display()
                );
                // **2.1.23（DEF-222-05）**：写回 `config.json` 之后**必须重锚提交点**，
                // 否则下一次启动会把这个（运维常规动作产生的）外部改写判成"撕裂"。
                match main_state::reanchor_state(dir, allow_shared_state_dir, "export-legacy") {
                    Ok(Some(true)) => {
                        println!("EXPORT-LEGACY-SUMMARY reanchor: 已重新锚定提交点（不会判撕裂）")
                    }
                    Ok(Some(false)) => {
                        println!("EXPORT-LEGACY-SUMMARY reanchor: 提交点与磁盘一致")
                    }
                    Ok(None) => {
                        println!("EXPORT-LEGACY-SUMMARY reanchor: `state/` 无提交点，无需重锚")
                    }
                    Err(e) => {
                        eprintln!("WARN: 重新锚定 `state/` 提交点失败：{e}");
                        eprintln!(
                            "（导出**已写回** {}；但提交点没更新 ⇒ 下次启动可能判撕裂。\
                             最常见原因：服务正在运行、持有 {}/.lock。\
                             处理：① 停服后重跑本命令（推荐）；或 ② 加 `--allow-shared-state-dir` 强制重锚（危险）。）",
                            p.display(),
                            dir.display()
                        );
                        return MIGRATE_RC_WRITTEN_NOT_REANCHORED;
                    }
                }
                println!(
                    "提示：回退到 2.1.21 二进制后，`state/` 目录**可以保留**（旧版不读它）；\
                     若要回到 2.1.22+，请把 `config_version` 提回当前值并重跑 migrate-config。"
                );
                MIGRATE_RC_OK
            }
            Err(e) => {
                eprintln!("ERROR: export-legacy 失败（**未改动任何文件**）：{e}");
                MIGRATE_RC_CONFIG
            }
        };
    }

    // ---- 1) 只做加法：补 default_config() 里缺的顶层键 ----
    let missing = missing_default_keys(&cfg);
    if let (Some(dst), Some(src)) = (cfg.as_object_mut(), default_config().as_object()) {
        for k in &missing {
            if let Some(v) = src.get(k) {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
    // ---- **2.1.24**：把"补进去的 `state_dir`"改成**本次真正使用**的目录 ----
    //
    // `default_config()` 里 `state_dir` 的值就是生产路径。若配置**本来没有**这个键，
    // 上面那一步会把它补成生产路径 —— 于是配置从此指向 `/var/lib/ebpdns/state`，
    // 而真源/提交点在 `--state-dir` 给的那个目录里 ⇒ "写着 A、用着 B"。
    // 判据：只在"原本没有该键"时**覆盖**（配置里已有值 = 用户给的值，绝不改动）。
    // **2.4.1（P3-01）**：`state_dir` 要写进 `config.json`（UTF-8 JSON）—— 非 UTF-8 的
    // `--state-dir` 无法无损表示；2.4.0 用 `display()` 写成 U+FFFD ⇒ 下次启动指向不存在的
    // 目录（“写着 A、用着 B”的静默错位）。只在“确实会落盘、且本次会写入该键”时 fail-closed。
    if !effective_dry_run && !cfg_had_state_dir {
        if let Some((d, _src)) = chosen.as_ref() {
            if d.to_str().is_none() {
                eprintln!(
                    "ERROR: `state/` 目录不是合法 UTF-8（{}）⇒ 无法无损写入 config.json 的 \
                     `state_dir`（JSON 只能承载 UTF-8）。**未改动任何文件**。\n\
                     处理：① `--state-dir` 改用 UTF-8 路径；或 ② 先给配置显式写入一个 UTF-8 \
                     的 `state_dir` 再重跑（迁移会把该值原样保留）。",
                    d.display()
                );
                return MIGRATE_RC_CONFIG;
            }
        }
    }
    let mut state_dir_steps: Vec<String> = Vec::new();
    let state_dir: PathBuf = match chosen.as_ref() {
        Some((d, src)) => {
            if !cfg_had_state_dir {
                cfg["state_dir"] = json!(d.display().to_string());
                state_dir_steps.push(format!(
                    "v2→v3: 补 state_dir={}（来源：{}；**不**使用生产默认路径）",
                    d.display(),
                    migrate_state_dir_source_label(*src)
                ));
            } else if cfg
                .get("state_dir")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(PathBuf::from)
                .is_some_and(|p| p != *d)
            {
                // 配置里有值、但本次用的是别处（`--state-dir` / 环境变量）⇒ 必须说清楚。
                eprintln!(
                    "WARN: 本次迁移使用 `state/` = {}（来源：{}），而配置里的 `state_dir` 是 {}。\
                     配置值**保持原样**（只做加法，不改用户给的值）；若想让两者一致，请手工改配置。",
                    d.display(),
                    migrate_state_dir_source_label(*src),
                    cfg.get("state_dir")
                        .and_then(Value::as_str)
                        .unwrap_or("<非字符串>")
                );
            }
            d.clone()
        }
        // 只读报告模式：用"无 state_dir"的无损口径（不导入规则、不删镜像键）。
        // 这里的路径**只用于打印提示**，不会被打包/读写（下面 `effective_dry_run` 保证不落盘）。
        None => PathBuf::from(crate::main_state::DEFAULT_STATE_DIR),
    };
    // ---- 2) schema 版本迁移（1→2 补键；**2→3 加法导入 + 删除 `config.json.rules`**）----
    // **不注入** rule_local_file / rule_sub_file：那两个是**运行时**按 config.json
    // 同目录推导的（见 `migrate_cfg`），写进文件反而会把安装机的路径固化到配置里。
    //
    // 2→3 的加法导入需要**真源路径**：报告模式下传 `None` ⇒ 与 `check-config` 同口径的
    // **无损**迁移（只补键、不导入规则、不删 `config.json.rules`）。
    let schema_state_dir = if report_only {
        None
    } else {
        Some(state_dir.as_path())
    };
    let (from, steps) = migrate_schema_full(&mut cfg, schema_state_dir, effective_dry_run);
    println!(
        "MIGRATE-SUMMARY state_dir: {}{}",
        state_dir.display(),
        if report_only {
            "（**仅用于报告**：未给出 state_dir ⇒ 未读写任何状态目录）"
        } else {
            ""
        }
    );
    for s in &state_dir_steps {
        println!("MIGRATE: {s}");
    }

    // **2.1.50（阶段 2）**：已移除的缓存策略就地回退（`tinylfu` / `partitioned` ⇒ `s3fifo`）。
    // 必须放在下面的 `validate_schema` **之前**：`validate_write` 已把旧值判为非法
    // （枚举里不再有它们），先回退才能让 `migrate-config` 真正把配置**修好**而不是中止。
    if let Some(old) = ebpdns_resolver::config::take_removed_cache_policy(&mut cfg) {
        println!("WARN: `cache_policy` = {old} 已移除（tinylfu/分区策略不再提供）⇒ 本工具已改写为 s3fifo");
    }

    // ---- 3) 落盘前先校验：迁移后的配置必须无 ERROR，否则**不写**（避免把坏配置写死）----
    let (warn, err) = validate_schema(&cfg);
    for w in &warn {
        println!("WARN: {w}");
    }
    for e in &err {
        eprintln!("ERROR: {e}");
    }
    if !err.is_empty() {
        eprintln!(
            "migrate-config 中止：迁移后的配置仍有 {} 条错误（**未改动任何文件**）",
            err.len()
        );
        return MIGRATE_RC_CONFIG;
    }

    let ver = cfg
        .get("config_version")
        .and_then(v_u64)
        .unwrap_or(LEGACY_CONFIG_VERSION as u64);
    println!(
        "MIGRATE-SUMMARY config_version: {from} → {ver}（{} 步 schema 迁移）",
        steps.len() + state_dir_steps.len()
    );
    println!("MIGRATE-SUMMARY missing_keys: {}", missing.len());
    if missing.is_empty() {
        println!("MIGRATE-SUMMARY missing_key_names: （无 —— 该配置已含本版本全部顶层键）");
    } else {
        println!("MIGRATE-SUMMARY missing_key_names: {}", missing.join(", "));
    }
    for s in &steps {
        // **2.3.3（P3-03）**：v4 残留形态的归一不是版本迁移，不打印 "v4 → v4"。
        if u64::from(from) < ver {
            println!("MIGRATE: v{from} → v{ver}: {s}");
        } else {
            println!("MIGRATE: {s}");
        }
    }
    // **2.1.22（验收要求：一行提示）**：迁移后规则真源的位置与形态。
    // **2.1.24**：报告模式（未落盘）下**不打**这一行 —— 它描述的是"这份配置会给服务什么样
    // 的 state_dir"，而本次一个字节都没写（打印它会让人以为配置已经指向那个目录）。
    if report_only {
        println!("STATE: 只读报告（**未落盘**）⇒ 没有生效的 `state_dir`，也没有规则真源");
    } else {
        println!("{}", rules_source_hint(&p, &cfg));
    }

    if report_only {
        eprintln!(
            "migrate-config：**只读报告**（未写任何文件；退出码 {MIGRATE_RC_NO_STATE_DIR}）。\
             请显式给出 state/ 目录后重跑：ebpdns migrate-config --config {} --state-dir <专用目录>",
            p.display()
        );
        return MIGRATE_RC_NO_STATE_DIR;
    }
    if dry_run {
        println!(
            "migrate-config --dry-run：以上为将要补齐的内容（**未写任何文件**；正式执行会先备份到 {}.bak.<ts>）",
            bounded_cfg_path(&p).display()
        );
        return MIGRATE_RC_OK;
    }
    if missing.is_empty() && steps.is_empty() && state_dir_steps.is_empty() {
        println!(
            "migrate-config：无需迁移（{} 已含本版本全部顶层键，config_version={ver}）",
            p.display()
        );
        return MIGRATE_RC_OK;
    }

    // ---- 4) 备份（写前）→ 原子写回 ----
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let bak = migrate_config_backup_path(&p, ts);
    // **2.3.8（P3-04）**：独占创建 + 不跟随符号链接（不再 `fs::copy` 覆盖既有回滚点）。
    // **2.3.9（P2-01）**：备份路径对超长配置名做有界派生（不再 `ENAMETOOLONG`）。
    if let Err(e) = write_migrate_config_backup(&p, &bak) {
        eprintln!(
            "ERROR: 备份失败（未改动原文件）：{} → {}: {e}\n\
             提示：若提示 “File exists”（同一秒内重复执行），本命令**不覆盖**既有回滚点 —— \
             请 1 秒后重试或先手工改名该 .bak 文件；若提示权限错误，请修好配置目录写权限；\
             若仍提示 “File name too long”，请报告配置文件名长度（2.3.9 起备份/临时名应已\
             有界派生，正常不应再出现）。",
            p.display(),
            bak.display()
        );
        return MIGRATE_RC_IO;
    }
    println!("MIGRATE-SUMMARY backup: {}", bak.display());

    let out = serde_json::to_vec_pretty(&cfg).unwrap_or_else(|_| b"{}".to_vec());
    let tmp = migrate_config_tmp_path(&p);
    if let Err(e) = std::fs::write(&tmp, &out) {
        eprintln!(
            "ERROR: 写临时文件失败（原文件未改动）：{}: {e}",
            tmp.display()
        );
        return MIGRATE_RC_IO;
    }
    // 权限对齐：先尝试复制原文件模式（0640 是安装脚本设定的值），失败则退 0644。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(md) = std::fs::metadata(&p) {
            let mode = md.permissions().mode() & 0o7777;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, &p) {
        eprintln!("ERROR: 原子替换失败（原文件未改动）：{}: {e}", p.display());
        let _ = std::fs::remove_file(&tmp);
        return MIGRATE_RC_IO;
    }
    // ---- 5) **重新锚定提交点**（2.1.23 / DEF-222-05）----
    //
    // `config.json` 是提交点记录的一个 part；上面这一步**绕过了 store** 直接改它。
    // 若不重锚，下一次启动 `load()` 会判"撕裂"（无历史世代时甚至 TORN）——
    // 而 `migrate-config` 是**运维常规动作**，不能变成"搞坏状态"的操作。
    match main_state::reanchor_state(&state_dir, allow_shared_state_dir, "migrate-config") {
        Ok(Some(true)) => {
            println!("MIGRATE-SUMMARY reanchor: 已把外部改写重新锚定到当前提交点（不会判撕裂）");
        }
        Ok(Some(false)) => {
            println!("MIGRATE-SUMMARY reanchor: 提交点与磁盘一致（无需重锚）");
        }
        Ok(None) => {
            println!("MIGRATE-SUMMARY reanchor: `state/` 无提交点（全新安装），无需重锚");
        }
        Err(e) => {
            // **2.1.24**：这里失败**不是**"迁移失败" —— 配置**已经**写回了，缺的只是重锚。
            // 2.1.23 把它报成 `rc=1`（与"IO/备份失败"同码），于是
            // `install.sh --migrate-config` 在"服务正在运行"这个**常规**场景下必然失败，
            // 而运维会以为迁移整体没做成（实测：`MIGRATE-RC=1` + `lock held by pid=…`）。
            // 现在：WARN + 专用退出码 `MIGRATE_RC_WRITTEN_NOT_REANCHORED`，并给两条出路
            //（都不再引用本子命令**不支持**的选项 —— `--state-dir` / `--allow-shared-state-dir`
            // 自 2.1.24 起是全局参数，可以直接写在本子命令后面）。
            eprintln!("WARN: 重新锚定 `state/` 提交点失败（**配置已写回，提交点未更新**）：{e}");
            eprintln!(
                "（配置**已写回** {}；但提交点没更新 ⇒ 下次启动可能判撕裂。\
                 最常见原因：服务正在运行、持有 {}/.lock。\
                 处理：① 停服后重跑 `ebpdns migrate-config --config {}`（推荐）；\
                 或 ② 加 `--allow-shared-state-dir` 强制重锚（危险）。）",
                p.display(),
                state_dir.display(),
                p.display()
            );
            return MIGRATE_RC_WRITTEN_NOT_REANCHORED;
        }
    }
    println!(
        "migrate-config：已补齐 {} 个缺失键并写回 {}（原文件备份在 {}）",
        missing.len(),
        p.display(),
        bak.display()
    );
    MIGRATE_RC_OK
}

/// `state/` 目录来源的可读标签（**2.1.24**：让"凭什么用这个目录"出现在输出里）。
fn migrate_state_dir_source_label(src: MigrateStateDirSource) -> &'static str {
    match src {
        MigrateStateDirSource::Cli => "--state-dir",
        MigrateStateDirSource::Config => "config.json.state_dir",
        MigrateStateDirSource::Env => "EBPDNS_STATE_DIR",
    }
}

/// `listen.<key>` 的三种取值形态。///
/// 区分「键缺失」与「显式关闭」是 v6 语义的关键：**缺失** → 用默认地址（v6 默认
/// `"[::]"`）；**显式关闭**（`false`/`null`/`""`）→ 不监听，且**不告警**。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ListenSpec {
    /// 键缺失。
    Missing,
    /// 显式关闭（`false` / `null` / 空串）。
    Off,
    /// 地址串（可能含内嵌端口）。
    Addr(String),
}

/// 读取 `listen.<key>`：区分「键缺失」「显式关闭」「地址串」。
///
/// **2.2.2（P1-02）**：显式关闭除 `false`/`null`/空串外，还接受 `"off"`/`"none"`/
/// `"disabled"`（大小写不敏感）—— 运维常用字符串表达关闭，此前会被当成主机名
/// `off` 解析失败后**静默回退 127.0.0.1**。
fn listen_spec(cfg: &Value, key: &str) -> ListenSpec {
    match cfg.get("listen").and_then(|l| l.get(key)) {
        None => ListenSpec::Missing,
        Some(Value::Null) | Some(Value::Bool(false)) => ListenSpec::Off,
        // `true` = 启用但用默认地址（与 `""` 区分：`""` 按契约是关闭）。
        Some(Value::Bool(true)) => ListenSpec::Addr(String::new()),
        Some(Value::String(s)) if is_off_keyword(s) => ListenSpec::Off,
        Some(Value::String(s)) => ListenSpec::Addr(s.trim().to_string()),
        Some(_) => ListenSpec::Missing,
    }
}

/// **2.2.2（P1-02）**：字符串形式的"显式关闭"关键字（空串 / off / none / disabled）。
fn is_off_keyword(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || matches!(t.to_ascii_lowercase().as_str(), "off" | "none" | "disabled")
}

/// IPv4（`listen.udp/tcp`）解析：键缺失或显式关闭一律回退 `default_host`
/// （与历史行为逐字一致：老配置写 `"udp": false`/缺键时仍监听回环，不会静默变成
/// 「什么都不监听」而把用户的服务直接打死）。
fn parse_listen_any(spec: &ListenSpec, default_host: &str) -> (String, Option<u16>) {
    match spec {
        ListenSpec::Addr(s) if !s.trim().is_empty() => parse_listen_cfg(Some(s.as_str())),
        _ => (default_host.to_string(), None),
    }
}

/// **2.2.2（P1-02）/ 2.2.3（P2-B）**：`listen.udp6/tcp6` 缺失时的**智能默认**
/// （保留双栈、按 v4 收敛暴露面）。
///
/// 2.2.1 及以前：键缺失 ⇒ 一律 `[::]`。用户只把 v4 绑到回环时，IPv6 仍监听**所有
/// 接口**（2.2.0 隔离实测 `ss` 同时出现 `127.0.0.1:15356` 与 `[::]:15356`）⇒ 开放
/// 解析器/放大面。2.2.2 起：
/// * v4 = `0.0.0.0` / `*` / 空（wildcard）⇒ `[::]`（**双栈默认保留**）；
/// * v4 = 回环（`127.0.0.1` / `localhost` / `::1` / **任何解析为 loopback 的主机名**）
///   ⇒ `[::1]`（只绑回环，不暴露；**不关闭 IPv6**，双栈语义保留）；
/// * v4 = 具体地址（LAN / 公网 IP）⇒ `[::]`（双栈 LAN 服务）；
/// * 主机名无法解析 ⇒ 与 [`resolve_bind`] 的回退保持一致，按回环处理（v4 会回退
///   `127.0.0.1`，v6 因此只能绑 `[::1]`，不能反而对 `[::]` 开放）。
///
/// 显式 `udp6/tcp6` 永远优先；`false` / `null` / `""` ⇒ **显式关闭** v6。
fn default_v6_host_for(v4_host: &str) -> String {
    let h = v4_host.trim();
    match h {
        "" | "0.0.0.0" | "*" | "::" => "[::]".to_string(),
        _ if listen_host_is_loopback(h) => "[::1]".to_string(),
        _ => "[::]".to_string(),
    }
}

/// **2.2.3（P2-B）**：监听主机是否"只绑回环"。
///
/// 与 2.2.2 只认字面量不同，这里对**任意主机名**做一次系统解析（`/etc/hosts` +
/// resolver）：全部解析结果都是 loopback ⇒ `true`。解析失败返回 `true`：因为
/// [`resolve_bind`] 对不可解析主机名会回退 `127.0.0.1`，此时 v6 也必须收敛到
/// `[::1]`，否则会出现"v4 只在本机、v6 却对所有接口开放"的错配。
fn listen_host_is_loopback(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match (h, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            !ips.is_empty() && ips.iter().all(|ip| ip.is_loopback())
        }
        Err(_) => true,
    }
}

/// IPv6（`listen.udp6/tcp6`）解析：`None` = **显式关闭**（不监听 v6，且不告警）；
/// `Some((host, 内嵌端口))` = 启用。
///
/// **2.2.2（P1-02）**：键缺失 / `true` 时不再无脑 `[::]`，而是按对应 IPv4 主机
/// [`default_v6_host_for`] 智能映射（回环 v4 ⇒ 只绑 `[::1]`）。
fn parse_listen6(spec: &ListenSpec, v4_host: &str) -> Option<(String, Option<u16>)> {
    match spec {
        ListenSpec::Off => None,
        ListenSpec::Missing => {
            let h = default_v6_host_for(v4_host);
            Some(parse_listen_cfg(Some(h.as_str())))
        }
        ListenSpec::Addr(s) if s.trim().is_empty() => {
            let h = default_v6_host_for(v4_host);
            Some(parse_listen_cfg(Some(h.as_str())))
        }
        ListenSpec::Addr(s) => Some(parse_listen_cfg(Some(s.as_str()))),
    }
}

/// 按给定顺序去重监听地址（`listen.udp="[::]"` 与默认 `listen.udp6="[::]"` 会给出同一
/// 地址；重复绑定同一 `(proto, addr)` 必 `EADDRINUSE`）。
fn dedupe_addrs(addrs: &[Option<SocketAddr>]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for a in addrs.iter().flatten() {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    out
}

/// **2.1.16（功能 7）**：把 `listen.*` + CLI 解析成**实际要绑定的地址列表**。
///
/// 启动路径与 `/api/reload` 热更新路径**共用本函数**，因此两条路径的语义不可能漂移
/// （端口优先级、裸主机容忍、v6 跟随、`[::]` 去重全部只有一份实现）。
///
/// 语义（与 v1.9.162 对齐，详见调用点的长注释）：
/// - 端口优先级：CLI `--dns-udp-port/--dns-tcp-port` > 该键内嵌端口 > `dns_port` > 5353；
/// - `listen.udp6/tcp6` 未写端口时**跟随对应 IPv4 的实际端口**（保证同端口双栈）；
/// - `listen.udp="[::]"` 与默认 `listen.udp6="[::]"` 给出同一地址 → 去重（否则 `EADDRINUSE`）。
fn listen_binds(cfg: &Value, args: &Args) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let udp_spec = listen_spec(cfg, "udp");
    let tcp_spec = listen_spec(cfg, "tcp");
    let (udp_host, udp_port_in_cfg) = parse_listen_any(&udp_spec, "127.0.0.1");
    let (tcp_host, tcp_port_in_cfg) = parse_listen_any(&tcp_spec, "127.0.0.1");
    let udp6 = parse_listen6(&listen_spec(cfg, "udp6"), &udp_host);
    let tcp6 = parse_listen6(&listen_spec(cfg, "tcp6"), &tcp_host);
    let dns_port_cfg = cfg
        .get("dns_port")
        .and_then(Value::as_u64)
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16);
    let udp_port = args
        .dns_udp_port
        .or(udp_port_in_cfg)
        .or(dns_port_cfg)
        .unwrap_or(5353);
    let tcp_port = args
        .dns_tcp_port
        .or(tcp_port_in_cfg)
        .or(dns_port_cfg)
        .unwrap_or(5353);
    if args.dns_udp_port.is_some() && udp_port_in_cfg.is_some() {
        tracing::info!(
            cli = ?args.dns_udp_port,
            config = ?udp_port_in_cfg,
            "listen.udp 内嵌端口被 CLI --dns-udp-port 覆盖"
        );
    }
    // v6 端口：CLI > `listen.*6` 内嵌端口 > 跟随同协议 IPv4 端口。
    let udp6_port = args
        .dns_udp_port
        .or(udp6.as_ref().and_then(|(_, p)| *p))
        .unwrap_or(udp_port);
    let tcp6_port = args
        .dns_tcp_port
        .or(tcp6.as_ref().and_then(|(_, p)| *p))
        .unwrap_or(tcp_port);
    let udp_bind_want = resolve_bind(&udp_host, udp_port, "listen.udp");
    let tcp_bind_want = resolve_bind(&tcp_host, tcp_port, "listen.tcp");
    let udp6_bind_want = udp6
        .as_ref()
        .map(|(h, _)| resolve_bind(h, udp6_port, "listen.udp6"));
    let tcp6_bind_want = tcp6
        .as_ref()
        .map(|(h, _)| resolve_bind(h, tcp6_port, "listen.tcp6"));
    let udp_binds = dedupe_addrs(&[Some(udp_bind_want), udp6_bind_want]);
    let tcp_binds = dedupe_addrs(&[Some(tcp_bind_want), tcp6_bind_want]);
    (udp_binds, tcp_binds)
}

/// 实际绑定地址 → `/api/status.endpoints`（`udp` / `udp6` / `tcp` / `tcp6` 四项）。
///
/// 语义固定：`udp`/`udp6` 取 UDP 列表中首个 IPv4 / IPv6 地址，`tcp`/`tcp6` 同理。
/// **如实**：v6 绑定失败（降级为仅 IPv4）或显式关闭的地址**不会**出现在快照里，
/// 绝不把配置意图伪装成「正在监听」。
fn endpoints_of(udp: &[SocketAddr], tcp: &[SocketAddr]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(4);
    for (base, list) in [("udp", udp), ("tcp", tcp)] {
        for (suffix, want_v6) in [("", false), ("6", true)] {
            if let Some(a) = list.iter().find(|a| a.is_ipv6() == want_v6) {
                out.push((format!("{base}{suffix}"), a.to_string()));
            }
        }
    }
    out
}

/// 从 [`endpoints_of`] 的产物里取某个名字的地址（仅启动日志用；缺失 → `"-"`）。
fn endpoint_of<'a>(eps: &'a [(String, String)], name: &str) -> &'a str {
    eps.iter()
        .find(|(n, _)| n == name)
        .map(|(_, a)| a.as_str())
        .unwrap_or("-")
}

/// 解析 `listen.udp/tcp` 的取值 → `(host, 内嵌端口)`。
///
/// 支持的写法（与 v1.9.162 的 `host:port` 契约兼容，并容忍常见简写）：
/// `"0.0.0.0"`（裸主机）/ `"127.0.0.1:53"` / `"[::]"` / `"[::1]:53"` / `"::"` / `"2001:db8::1"`。
/// 无法识别（未闭合 `[`、`host:`、`host:abc`）时把整串当主机名处理，交由
/// [`resolve_bind`] 尽力解析并告警——**绝不静默丢弃整条配置**。
fn parse_listen_cfg(raw: Option<&str>) -> (String, Option<u16>) {
    let s = raw.unwrap_or("").trim();
    if s.is_empty() {
        return ("127.0.0.1".to_string(), None);
    }
    // `[v6]` / `[v6]:port`
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let host = &rest[..close];
            let port = rest[close + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            if !host.is_empty() {
                return (host.to_string(), port);
            }
        }
        // 未闭合/空方括号：按主机名处理（后续会解析失败并告警）。
        return (s.to_string(), None);
    }
    // 裸 IPv6（多于一个冒号）——不能再按 `host:port` 切。
    if s.matches(':').count() > 1 {
        return (s.to_string(), None);
    }
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) if !h.is_empty() => (h.to_string(), Some(port)),
            _ => (s.to_string(), None),
        },
        None => (s.to_string(), None),
    }
}

/// 解析监听地址：IP 字面量直接构造；主机名走一次尽力解析（首个结果）。
/// 解析失败 → 回退 `127.0.0.1` 并**告警**（不静默）。
fn resolve_bind(host: &str, port: u16, key: &str) -> SocketAddr {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return SocketAddr::new(ip, port);
    }
    if let Ok(mut it) = (host, port).to_socket_addrs() {
        if let Some(a) = it.next() {
            return a;
        }
    }
    tracing::warn!(
        key,
        host,
        port,
        "监听地址无法解析（既不是 IP 也不是可解析主机名）→ 回退 127.0.0.1"
    );
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// **2.3.4（P3-01）/ 2.3.5（P3-02）**：应用显式 CLI 覆盖，并返回**取值确实变化**的步骤。
///
/// 返回值用于两件事：① 让调用方把这些覆盖并入 [`StartupMigration::changed`]（CLI 覆盖
/// 同样会被 state 首次提交写进 `config.json` ⇒ 必须先备份再写盘）；② 日志可归因。
/// 与磁盘现值相同的覆盖**不算**变更（避免每次带同样参数重启都重复备份）。
///
/// **2.3.5（P3-02）**：比较的是 `serde_json::Value` —— **值与 JSON 类型同时比较**。
/// 旧配置/旧前端把端口写成字符串 `"8353"` 时，`--api-port 8353` 的值没变但类型会被
/// 改写成数字；2.3.4 只按数值比较 ⇒ `changed=false`、不备份。现在"字符串→数字"同样
/// 算 changed（先备份、再由 state 首次提交写盘）；只有**值+类型都相同**才跳过。
fn apply_cli_overrides(cfg: &mut Value, args: &Args) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    if let Some(p) = args.dns_udp_port {
        let want = json!(p);
        let cur = cfg.get("dns_port").cloned().unwrap_or(Value::Null);
        if cur != want {
            steps.push(format!("dns_port: {cur} → {p}"));
            cfg["dns_port"] = want;
        }
    }
    if let Some(p) = args.api_port {
        let want = json!(p);
        let cur = cfg["api"].get("port").cloned().unwrap_or(Value::Null);
        if cur != want {
            steps.push(format!("api.port: {cur} → {p}"));
            cfg["api"]["port"] = want;
        }
    }
    if let Some(h) = &args.api_host {
        if cfg["api"].get("host").and_then(Value::as_str) != Some(h.as_str()) {
            let old = cfg["api"].get("host").cloned().unwrap_or(Value::Null);
            steps.push(format!("api.host: {old} → {h}"));
            cfg["api"]["host"] = json!(h);
        }
    }
    steps
}

/// 配置 JSON → ResolverConfig（以默认值为基线；启动路径用）。
fn cfg_to_resolver(cfg: &Value) -> ResolverConfig {
    let mut rc = ResolverConfig::default();
    apply_cfg(&mut rc, cfg);
    rc
}

/// 配置 JSON → ResolverConfig，**以上次生效配置为基线**（热重载路径用）。
///
/// 关键修复：旧实现每次 `PUT /api/config` 后都从 `ResolverConfig::default()` 重建，
/// 导致所有未被 `cfg_to_resolver` 读取的键（serve_stale / speed_test / padding /
/// health_* / rule_sub_interval …）被**静默重置为
/// 硬编码默认值**，用户在控制台改了也不生效甚至被回退。现在：
/// 1. 以当前生效配置为基线，仅覆盖配置里明确给出的键；
/// 2. 把 `ResolverConfig` 的全部字段都接线；
/// 3. 数值同时接受数字与数字字符串（旧前端会把端口/权重写成字符串）。
fn cfg_to_resolver_from(base: ResolverConfig, cfg: &Value) -> ResolverConfig {
    let mut rc = base;
    apply_cfg(&mut rc, cfg);
    rc
}

/// 数值读取：接受 JSON number 与数字字符串。
fn v_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok().or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f as u64)
        }),
        _ => None,
    }
}

fn v_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn v_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        // 兼容 "true"/"1" 之类字符串形态（旧前端 checkbox 序列化差异）。
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_u64().map(|x| x != 0),
        _ => None,
    }
}

/// 把配置 JSON 覆盖到 `rc`（只覆盖配置里出现的键）。
fn apply_cfg(rc: &mut ResolverConfig, cfg: &Value) {
    let num = |k: &str| cfg.get(k).and_then(v_u64);
    let fnum = |k: &str| cfg.get(k).and_then(v_f64);
    let flag = |k: &str| cfg.get(k).and_then(v_bool);

    /* ---- 缓存 ---- */
    if let Some(v) = num("cache_size") {
        rc.cache_size = v as usize;
    }
    if let Some(v) = num("cache_bytes") {
        rc.cache_bytes = v;
    }
    if let Some(v) = num("max_entry_bytes") {
        rc.max_entry_bytes = v;
    }
    if let Some(v) = num("negative_pct") {
        rc.negative_pct = v;
    }
    if let Some(v) = cfg.get("cache_policy").and_then(Value::as_str) {
        // **2.2.0（能力 1）**：唯一策略是 S3-FIFO（SOSP'23）。
        //
        // 非法/已移除取值（`lru`/`tinylfu`/`partitioned`）在启动期与写路径都已被
        // 硬拒绝（`check-config` rc=2 / 启动 exit 2 / `PUT /api/config` 400），
        // 能走到这里的只有合法值；这里仍 **fail-safe**：不认识的取值保持 `s3fifo`，
        // 绝不落到别的引擎（那会静默改变容量/命中率语义）。
        if ebpdns_resolver::config::is_removed_cache_policy(v) {
            tracing::error!(
                old = %v,
                "cache_policy={v} 已移除（2.2.0 只提供 S3-FIFO）—— 本次按 s3fifo 处理；\
                 请把配置里的 cache_policy 改为 s3fifo 或运行 `ebpdns migrate-config`"
            );
        }
        rc.cache_policy = "s3fifo".to_string();
    }
    /* ---- **2.2.0（能力 5）：TLS 策略 ---- */
    if let Some(v) = cfg.get("tls_min_version").and_then(Value::as_str) {
        let n = v.trim();
        if matches!(n, "1.2" | "1.3") {
            rc.tls_min_version = n.to_string();
        } else {
            tracing::error!(value = %v, "tls_min_version 非法（允许 1.2 | 1.3）—— 保持上一代取值");
        }
    }
    if let Some(v) = cfg.get("tls_ca_file").and_then(Value::as_str) {
        rc.tls_ca_file = v.trim().to_string();
    }
    if let Some(v) = flag("tls_use_system_roots") {
        rc.tls_use_system_roots = v;
    }
    if let Some(v) = flag("cache_persist") {
        rc.cache_persist = v;
    }
    if let Some(v) = num("persist_ttl") {
        rc.persist_ttl = v as u32;
    }

    /* ---- 编排 ---- */
    if let Some(v) = num("max_parallel_upstreams") {
        rc.max_parallel_upstreams = v.max(1) as usize;
    }
    // **2.1.15**：单上游在途请求上限（`0` = 关闭闸门；默认
    // `DEFAULT_UPSTREAM_MAX_INFLIGHT`=32，依据见 ebpdns-upstream 的常量文档）。
    if let Some(v) = num("upstream_max_inflight") {
        rc.upstream_max_inflight = v as usize;
    }
    if let Some(v) = num("timeout_ms") {
        rc.timeout_ms = v;
    }
    if let Some(v) = num("nxdomain_quorum") {
        rc.nxdomain_quorum = v as usize;
    }
    // **2.2.6（P2-A2）**：混合负票处置策略。写路径/启动期已 fail-closed 校验，这里
    // 仍按 fail-safe 处理：只认 `nodata` / `servfail`，其它取值保持上一代（不静默改成
    // 另一个语义）。大小写不敏感。
    if let Some(v) = cfg.get("negative_mixed_policy").and_then(Value::as_str) {
        let n = v.trim().to_ascii_lowercase();
        if matches!(n.as_str(), "nodata" | "servfail") {
            rc.negative_mixed_policy = n;
        } else {
            tracing::error!(
                value = %v,
                "negative_mixed_policy 非法（允许 nodata | servfail）—— 保持上一代取值"
            );
        }
    }
    if let Some(v) = flag("fallback") {
        rc.fallback = v;
    }
    if let Some(v) = flag("rebind_protection") {
        rc.rebind_protection = v;
    }
    if let Some(v) = flag("edns") {
        rc.edns = v;
    }
    if let Some(v) = flag("prefetch") {
        rc.prefetch = v;
    }
    // ---- **2.1.20（F-02 修复：预取调参键没有 JSON 键 / 死字段）** ----
    //
    // 审计 F-02 实测：`prefetch_trigger` / `prefetch_target` 在 `unused_fields` 里
    // （声明了但**没有任何读取点**），而 `prefetch_interval`（周期，默认 300s）
    // **没有对应的 JSON 配置键** ⇒ 用户无法调整预取周期，也无法调整触发阈值。
    // 现在四个键全部可配（`prefetch_max` 见下）：
    //   * `prefetch_interval`：后台续期扫描周期（秒，下限 1）——"多久扫一次队列"；
    //   * `prefetch_trigger`：剩余 TTL **低于或等于**该值才入队**并且**真的发上游续期
    //     （秒；0 = 关闭按剩余 TTL 的预取）。**2.1.21（DEF-220-01）**：入队闸门
    //     （`lib.rs::schedule_prefetch`）与续期闸门（`background.rs::do_prefetch`）
    //     是**同一条判据**；2.1.20 及以前 `do_prefetch` 另有一条**未文档化**的
    //     `left < ttl*0.15` 暗闸门，使 `trigger > ttl`（如 3600/300）时**入队却永不续期**；
    //   * `prefetch_target`：续期回填时的 **TTL 上限**（秒；0 = 不额外收紧）。
    //     **2.1.21（DEF-220-11）**：经 `ResolveOpts::ttl_cap` 传到 `fill_cache`，
    //     真的生效（此前是全树零读取点的死字段）；
    //   * `prefetch_max`：队列上界（原有）。

    if let Some(v) = fnum("prefetch_interval") {
        if v.is_finite() {
            rc.prefetch_interval = v.max(1.0);
        }
    }
    if let Some(v) = fnum("prefetch_trigger") {
        if v.is_finite() && v >= 0.0 {
            rc.prefetch_trigger = v;
        }
    }
    if let Some(v) = fnum("prefetch_target") {
        if v.is_finite() && v >= 0.0 {
            rc.prefetch_target = v;
        }
    }
    if let Some(v) = num("prefetch_max") {
        rc.prefetch_max = v as usize;
    }
    if let Some(v) = flag("speed_test") {
        rc.speed_test = v;
    }
    if let Some(v) = flag("ipv6") {
        rc.ipv6 = v;
    }
    if let Some(v) = flag("prefer_ipv4") {
        rc.prefer_ipv4 = v;
    }
    if let Some(v) = flag("ipv4_first") {
        rc.ipv4_first = v;
    }
    if let Some(v) = num("prefetch_max") {
        rc.prefetch_max = v as usize;
    }

    /* ---- 2.1.16 新增键 ---- */
    // ① 收包并行化：0 = 自动（CPU 核数），1 = 退回旧行为，N>1 = N 个 REUSEPORT socket。
    if let Some(v) = num("udp_workers") {
        rc.udp_workers = v as usize;
    }
    // ② 在途查询合并。
    if let Some(v) = flag("single_flight") {
        rc.single_flight = v;
    }
    // ⑥ 配置 schema 版本（迁移在 `crate::config_version::migrate_cfg` 中先行完成；
    // 这里只把它读进 ResolverConfig 以便 `/api/config` 回显当前生效版本）。
    if let Some(v) = num("config_version") {
        rc.config_version = v as u32;
    }
    // ⑨ 上游连接池预热：优先读嵌套 `warmup` 对象，其次读扁平别名键。
    let warm = cfg.get("warmup");
    if let Some(v) = warm
        .and_then(|w| w.get("enabled"))
        .and_then(v_bool)
        .or_else(|| flag("warmup_enabled"))
    {
        rc.warmup_enabled = v;
    }
    if let Some(v) = warm
        .and_then(|w| w.get("queries"))
        .and_then(v_u64)
        .or_else(|| num("warmup_queries"))
    {
        // 夹取到 [1, 8]：预热是"建立连接 + 喂滑窗样本"，超过 8 条只是浪费配额。
        rc.warmup_queries = (v as usize).clamp(1, 8);
    }
    if let Some(v) = warm
        .and_then(|w| w.get("timeout_ms"))
        .and_then(v_u64)
        .or_else(|| num("warmup_timeout_ms"))
    {
        rc.warmup_timeout_ms = v;
    }
    /* ---- TTL / 过期兜底 ---- */
    if let Some(v) = num("ttl") {
        rc.ttl = v as u32;
    }
    if let Some(v) = num("ttl_min") {
        rc.ttl_min = v as u32;
    }
    if let Some(v) = num("ttl_max") {
        rc.ttl_max = v as u32;
    }
    // P1-2：负缓存 TTL 硬上限（0 = 关闭上限；缺省 60）。
    if let Some(v) = num("neg_ttl_max") {
        rc.neg_ttl_max = v as u32;
    }
    // 2.1.12 优化项 ①：RFC 8020 父域 NXDOMAIN 推断（登记 + 匹配）。
    if let Some(v) = flag("rfc8020_infer") {
        rc.rfc8020_infer = v;
    }
    // 2.1.12 优化项 ①：登记/匹配深度上限（标签数），夹取到 [1, 127]。
    if let Some(v) = num("rfc8020_max_labels") {
        rc.rfc8020_max_labels = (v as usize).clamp(1, 127);
    }
    // 2.1.12 优化项 ②：上游评分成功率惩罚下限，夹取到 (0, 1]。
    // 缺省/非法值（0、NaN、负数）保持默认 0.5 —— 0 会让 `1/sr` 无界，
    // 从而把上游永久饿死（见 config.rs 字段注释）。
    if let Some(v) = fnum("rating_sr_floor") {
        if v.is_finite() && v > 0.0 {
            rc.rating_sr_floor = v.clamp(1e-3, 1.0);
        }
    }
    if let Some(v) = flag("serve_stale") {
        rc.serve_stale = v;
    }
    if let Some(v) = fnum("stale_ttl") {
        rc.stale_ttl = v;
    }

    /* ---- 熔断 ---- */
    // 页面（v1.9.162 契约）写 circuit_fails/circuit_open_s，旧键 cb_* 仍兼容。
    if let Some(v) = num("circuit_fails").or_else(|| num("cb_fails")) {
        rc.circuit_fails = v as u32;
    }
    if let Some(v) = fnum("circuit_open_s").or_else(|| fnum("cb_open_s")) {
        rc.circuit_open_s = v;
    }
    // 2.1.8 优化项 5：指数退避封顶（不得小于首次窗口，否则退化为固定窗口）。
    if let Some(v) = fnum("circuit_open_max_s") {
        rc.circuit_open_max_s = if v.is_finite() && v > 0.0 { v } else { 120.0 };
    }

    /* ---- 2.1.8 数据面自适应（优化项 2/3/4） ---- */
    if let Some(v) = num("probe_timeout_ms") {
        rc.probe_timeout_ms = v;
    }
    if let Some(v) = flag("adaptive_parallel") {
        rc.adaptive_parallel = v;
    }
    if let Some(v) = num("hedge_after_ms") {
        rc.hedge_after_ms = v.max(1);
    }
    // 2.1.11 优化项 3：逐上游 p90 对冲因子（非法/非有限/<=0 → 保持默认 1.0）。
    if let Some(v) = fnum("hedge_slowest_factor") {
        if v.is_finite() && v > 0.0 {
            rc.hedge_slowest_factor = v;
        }
    }
    if let Some(v) = flag("adaptive_timeout") {
        rc.adaptive_timeout = v;
    }
    if let Some(v) = fnum("adaptive_timeout_k") {
        rc.adaptive_timeout_k = if v.is_finite() && v > 0.0 { v } else { 5.0 };
    }
    if let Some(v) = num("adaptive_timeout_min_ms") {
        rc.adaptive_timeout_min_ms = v.max(1);
    }

    /* ---- EDNS / 投毒防护 ---- */
    if let Some(v) = num("edns_udp_size") {
        rc.edns_udp_size = v as u32;
    }
    if let Some(v) = num("edns_client_max_size") {
        rc.edns_client_max_size = v as u16;
    }
    if let Some(v) = cfg.get("edns_client_subnet").and_then(Value::as_str) {
        rc.edns_client_subnet = if v.trim().is_empty() {
            None
        } else {
            Some(v.trim().to_string())
        };
    }
    if let Some(v) = flag("padding") {
        rc.padding = v;
    }
    if let Some(v) = flag("dnssec_0x20") {
        rc.dnssec_0x20 = v;
    }
    /* ---- 阶段 3-14：缓存键变体 ---- */
    //
    // `dnssec_cache_variants`：`DO` 位是否参与缓存键（默认 true）。置 false **退回
    //   旧行为**（DO 与非 DO 共用一条条目），仅用于"确认上游永不返回 RRSIG"的部署。
    //
    // `ecs_cache_variants`（默认 false）：**当前只作为配置键接收**。`edns_client_subnet`
    //   **不会**外发给上游（`production.rs::spawn_one` 的 `ecs` 形参恒为 `None`）⇒
    //   按客户端子网分裂缓存只会产生无意义的碎片（同一答案被复制 N 份、命中率下降、
    //   内存上升），因此这里**只打 WARN**，键形态不变。将来若真的外发 ECS，必须在
    //   `CacheKey` 里同时实现规范化 subnet 变体（见 `config.rs::ecs_cache_variants`）。
    if let Some(v) = flag("dnssec_cache_variants") {
        rc.dnssec_cache_variants = v;
    }
    if let Some(v) = flag("ecs_cache_variants") {
        rc.ecs_cache_variants = v;
        if v {
            tracing::warn!(
                "ecs_cache_variants=true，但 **ECS 未外发**（`edns_client_subnet` 只落配置、\
                 上游查询恒不带 ECS option，见 production.rs::spawn_one）⇒ 缓存键**不按**\
                 客户端子网分裂（避免无意义碎片）。本键目前只作配置接收；\
                 如确需按子网分流，请先实现上游 ECS 外发 + CacheKey 的 subnet 变体"
            );
        }
    }
    /* ---- 健康检查 ---- */
    if let Some(v) = num("health_check_interval") {
        rc.health_check_interval = v;
    }
    if let Some(v) = cfg.get("health_probe_domain").and_then(Value::as_str) {
        if !v.trim().is_empty() {
            rc.health_probe_domain = v.trim().to_string();
        }
    }
    if let Some(v) = num("health_probe_timeout_ms") {
        rc.health_probe_timeout_ms = v;
    }
    if let Some(v) = num("rule_sub_interval") {
        rc.rule_sub_interval = v;
    }

    /* ---- 候选 IP 测速 ---- */
    if let Some(v) = num("speed_interval_ms") {
        rc.speed_interval_ms = v;
    }
    if let Some(v) = num("speed_timeout_ms") {
        rc.speed_timeout_ms = v;
    }
    if let Some(v) = flag("ip_speed_check") {
        rc.ip_speed_check = v;
    }
    if let Some(v) = cfg.get("ip_speed_probe").and_then(Value::as_str) {
        // 页面词表：both / udp53 / tcp443；其余值（含地址形态）回退 both。
        rc.ip_speed_probe = match v.trim().to_ascii_lowercase().as_str() {
            "udp53" | "udp" => "udp53".to_string(),
            "tcp443" | "tcp" => "tcp443".to_string(),
            _ => "both".to_string(),
        };
    }
    if let Some(v) = num("ip_speed_cache_ttl") {
        rc.ip_speed_cache_ttl = v as u32;
    }

    /* ---- bootstrap DNS ---- */
    // 兼容字符串（"1.2.3.4:53"）与数组（["1.2.3.4", ...]）两种形状；无端口补 53。
    if let Some(v) = cfg.get("bootstrap_dns") {
        let text = match v {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        };
        if let Some(first) = text
            .split([' ', ',', ';'])
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            rc.bootstrap_dns = if first.contains(':') {
                first.to_string()
            } else {
                format!("{first}:53")
            };
        }
    }

    /* ---- 规则订阅 URL 列表 ---- */
    if let Some(arr) = cfg.get("rule_subscriptions").and_then(Value::as_array) {
        rc.subscriptions = arr
            .iter()
            .filter_map(|s| {
                s.get("url")
                    .and_then(Value::as_str)
                    .or_else(|| s.as_str())
                    .map(String::from)
            })
            .filter(|s| !s.trim().is_empty())
            .collect();
    }

    /* ---- upstreams ---- */
    // 键名兼容：v1.9.162 用 `addr`，2.0 模板用 `host`；两者都接受（addr 优先）。
    if let Some(arr) = cfg.get("upstreams").and_then(Value::as_array) {
        rc.upstreams = arr
            .iter()
            .filter_map(|u| {
                let obj = u.as_object()?;
                let host = obj
                    .get("host")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("addr").and_then(Value::as_str))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if host.is_empty() {
                    return None;
                }
                let proto = obj
                    .get("proto")
                    .and_then(Value::as_str)
                    .unwrap_or("udp")
                    .trim()
                    .to_ascii_lowercase();
                // 端口：数字或数字字符串；缺省按协议给默认值（与 1.9.162 一致）。
                // **2.3.2（P2-01）**：缺省值走 [`default_upstream_port`] —— 与兼容扫描 / overlay
                // 的端口键**同源**，杜绝"WARN 说兼容、overlay 不命中"。
                let port = obj
                    .get("port")
                    .and_then(v_u64)
                    .map(|p| p.clamp(1, 65535) as u16)
                    .unwrap_or_else(|| default_upstream_port(&proto));
                Some(ebpdns_resolver::config::UpstreamCfg {
                    id: obj
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or(&host)
                        .to_string(),
                    name: obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(&host)
                        .to_string(),
                    proto,
                    host,
                    port,
                    // DoH/DoH3 请求路径（config.json 的 `url`）。此前该字段**未读取**，
                    // 由 production 侧重建（且重建成了完整 URL）→ 见 request_path 说明。
                    url: obj
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    enabled: obj.get("enabled").and_then(v_bool).unwrap_or(true),
                    latency: obj.get("latency").and_then(v_u64).unwrap_or(5000) as u32,
                    weight: obj.get("weight").and_then(v_f64).unwrap_or(1.0),
                    group: obj.get("group").and_then(Value::as_str).map(String::from),
                    allow_private_ip: obj
                        .get("allow_private_ip")
                        .and_then(v_bool)
                        .unwrap_or(false),
                })
            })
            .collect();
    }

    // P3 fix: upstream empty warning
    if cfg.get("upstreams").and_then(Value::as_array).is_some() && rc.upstreams.is_empty() {
        eprintln!("WARNING: upstreams configured but all skipped - check host/addr field");
    }

    /* ---- rules ---- */
    // 键名兼容：2.0 内部/落盘用 `match_raw`（`config.json` 的 rules[] 就是它），
    // v1.9.162 与前端用 `match`，更早的旧版用 `pattern`。
    //
    // 缺陷（P0）：此前这里只把 `match` 复制成 `match_raw`，而 `rule_from_json`
    // 读的是 `match`（`normalize_rule` 只认 `pattern`→`match`）→ 磁盘上带
    // `match_raw` 的规则条目**全部解析失败被丢弃**，`Resolver::reload()` 于是把
    // 规则索引重建为空（连 101146 条订阅规则一起丢）：实测 `POST /api/reload`
    // 后 `pipeline.rules` 101147 → 0、`status.rule_hits` 不再增长。
    // 这里统一归一到 `match`，`normalize_rule` 侧也接受 `match_raw`（双保险）。
    if let Some(arr) = cfg.get("rules").and_then(Value::as_array) {
        rc.rules = arr
            .iter()
            .filter_map(|r| {
                let mut m = r.as_object()?.clone();
                let has_match = m
                    .get("match")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !has_match {
                    let alt = ["match_raw", "pattern"].iter().find_map(|k| {
                        m.get(*k)
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
                    if let Some(v) = alt {
                        m.insert("match".into(), Value::String(v));
                    }
                }
                rule_from_json(m, RuleSource::Local)
            })
            .collect();
    }
}

/* ---------------- 缓存落盘 ---------------- */

/// **2.1.16（修复项 4）：崩溃安全的原子写。**
///
/// `write → fsync(file) → rename → fsync(dir)` 四步，缺一不可：
/// - 只 `write` 不 `fsync`：数据还在 page cache 里，`kill -9`（或断电）后
///   **rename 已生效但 tmp 内容未落盘** → 目标文件变成 0 字节 / 半截 JSON。
///   这正是 2.1.15 实测"重启后 `cache.json` 解析失败、缓存整表丢失"的机理。
/// - `rename` 后不 `fsync(dir)`：目录项本身未持久化，崩溃后可能回到旧文件名
///   （旧文件已被 rename 覆盖 → 两个名字都指不到内容）。
///
/// 返回 `Err` 时**目标文件保持原样**（rename 是原子的），绝不会出现半截文件。
pub fn write_json_atomic(path: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    write_json_atomic_with(path, |w| w.write_all(body))
}

/// **2.1.25（B8 性能项）**：[`write_json_atomic`] 的**流式**版本 —— 四步语义
/// （`write → fsync(file) → rename → fsync(dir)`）逐字不变，只是内容由回调**分块**
/// 写进 64 KiB 的 `BufWriter`，因此调用方**不必**先把整份 JSON 拼进一个 `Vec<u8>`。
///
/// 崩溃安全的那条不变式完全依赖本函数（回调只影响"写什么字节"，不影响
/// "什么时候 fsync / rename"）：回调返回 `Err` ⇒ **不 rename**，目标文件保持原样，
/// 半截的 `.tmp` 会被下次启动的 `startup_cleanup` 清掉。
pub fn write_json_atomic_with<F>(path: &std::path::Path, body: F) -> std::io::Result<()>
where
    F: FnOnce(&mut std::io::BufWriter<std::fs::File>) -> std::io::Result<()>,
{
    // **2.1.36（D 批）**：四步协议由 `ebpdns-fs` 唯一实现；这里只固定
    // `config.json.tmp` 命名（逐字保留）与"失败保留 tmp（由启动清理回收）"。
    ebpdns_fs::atomic_write_with(path, &ebpdns_fs::WriteOptions::json_tmp(), body)
}

/// **2.1.29**：v1 JSON 恢复（**逐字保留** 2.1.28 的 `restore_cache`，作为回退/对拍与
/// `EBPDNS_CACHE_FORMAT=v1` 紧急回滚路径；v2 稳态不调用它）。
pub(crate) async fn restore_cache_v1(
    resolver: &Arc<Resolver>,
    path: &std::path::Path,
    persist_ttl: f64,
) {
    // 文件 IO 放 spawn_blocking，不阻塞 async runtime。
    let path_owned = path.to_path_buf();
    let read = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path_owned)).await;
    let s = match read {
        Ok(Ok(s)) => s,
        // **2.1.18（修复项 10）**：**不再静默**。用户实测"重启缓存全丢"时，
        // 老实现无论"文件不存在""权限拒绝""内容损坏"都是**同一个静默 return**，
        // 于是排障时看不到任何线索。现在三态分开：
        //   ① 文件不存在（首次启动/从未落盘）→ info（正常）；
        //   ② 读失败（权限/IO）→ **ERROR**（这就是"重启丢缓存"最可能的原因）；
        //   ③ JSON 解析失败 → **ERROR**（文件损坏 / 半截写）。
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            // **2.1.19（修复项 1 补漏）**："文件不存在"是**正常首启**，但同样必须把
            // 丢弃计数**重置为本次值**（0,0,0）—— 否则上一次启动的文件级失败会残留，
            // 让本次的 `/api/status.cache.restore_drops` 显示上一次的 `failed`。
            resolver.cache().clear_file_level();
            tracing::info!(
                "缓存文件不存在（首次启动或从未落盘）：{}（cache_persist=true 时退出会写入）",
                path.display()
            );
            return;
        }
        Ok(Err(e)) => {
            // **2.1.19（修复项 1 补漏）**：读失败同样是"本次恢复没有恢复任何条目" ⇒
            // 记录到 `failed`（至少 1）并补一条 WARN（ERROR 保留）。
            resolver.cache().record_file_level_failure(1);
            tracing::error!(
                "**缓存恢复失败（读文件）**：{} —— {e}。请检查 cache_file 路径与运行用户权限\
                 （systemd 需 ReadWritePaths 覆盖该目录）；本次启动缓存为空",
                path.display()
            );
            tracing::warn!(
                dropped_failed = 1,
                "缓存恢复失败（读文件）：本次**一条都未恢复** ⇒ \
                 `/api/status.cache.restore_drops.failed` 记为 1（该值反映本次结果，不是上一次的残留）"
            );
            return;
        }
        Err(e) => {
            resolver.cache().record_file_level_failure(1);
            tracing::error!("缓存恢复任务 join 失败：{e}（本次启动缓存为空）");
            tracing::warn!(
                dropped_failed = 1,
                "缓存恢复任务 join 失败：本次**一条都未恢复** ⇒ `restore_drops.failed` 记为 1"
            );
            return;
        }
    };
    let entries = match serde_json::from_str::<Value>(&s) {
        Ok(v) => v,
        Err(e) => {
            // **2.1.19（修复项 1 补漏：部署代理实测的真实缺陷）**：文件级 JSON 损坏
            // 以前**只** `tracing::error!` 后 `return` —— 既不补 WARN，也**不置位
            // `failed`** ⇒ `DnsCache::last_restore_drops()` 保留**上一次 restore 的陈旧
            // 值**，两端点同时显示 `failed: 0`（**说谎**）。实测：截断 JSON
            // `[{"domain":"trunc...","answers":[` ⇒ ERROR=1、WARN=0、两端口
            // `{"expired":0,"failed":0,"legacy":0}`。
            //
            // 现在：①把本次结果写进外壳的文件级记录（`failed >= 1`）；
            //       ②补一条 WARN（含路径与原因），ERROR 保留；
            //       ③`failed` 的单位在这里是"整个文件"，故取 1（per-entry 路径才是条数）。
            resolver.cache().record_file_level_failure(1);
            tracing::error!(
                "**缓存恢复失败（JSON 解析）**：{} —— {e}。文件可能损坏或被截断；\
                 本次启动缓存为空（下次落盘会重写该文件）",
                path.display()
            );
            tracing::warn!(
                dropped_failed = 1,
                path = %path.display(),
                "**整个缓存文件不可解析**（{e}）：本次**一条都未恢复** ⇒ \
                 `/api/status.cache.restore_drops.failed` 与 `/api/cache/stats.restore_drops.failed` \
                 都会显示 1（此前它们会显示 0 —— 那是上一次 restore 的陈旧值，属说谎）。\
                 文件会被下一次落盘整体重写。"
            );
            return;
        }
    };
    // **2.1.19（修复项 1 补漏）**：JSON 合法但**顶层不是数组**（例如被写成对象/null）
    // 同样是"文件不可用" —— 以前 `unwrap_or_default()` 会静默变成空数组，于是
    // `restore(&[])` 把计数清零并**报告 0 丢弃**（又一次说谎）。现在显式判定。
    let Some(arr) = entries.as_array().cloned() else {
        resolver.cache().record_file_level_failure(1);
        // 形状名用 `is_*` 判定（避免在本作用域里再命名 `serde_json::Value`）。
        let shape = if entries.is_object() {
            "object"
        } else if entries.is_null() {
            "null"
        } else if entries.is_boolean() {
            "bool"
        } else if entries.is_number() {
            "number"
        } else if entries.is_string() {
            "string"
        } else {
            "array"
        };
        tracing::error!(
            "**缓存恢复失败（形状不对）**：{} 的顶层不是 JSON 数组（实为 {}）；\
             本次启动缓存为空（下次落盘会重写该文件）",
            path.display(),
            shape
        );
        tracing::warn!(
            dropped_failed = 1,
            path = %path.display(),
            "**缓存文件顶层不是数组**：本次**一条都未恢复** ⇒ `restore_drops.failed` 记为 1\
             （此前会被静默当成空数组 ⇒ 显示 0，属说谎）"
        );
        return;
    };
    let now = ebpdns_server::telemetry::now_epoch();
    resolver.cache().restore(&arr, now, persist_ttl);
    // **2.1.19（修复项 1）**：把**策略无关**的丢弃计数一并打进"缓存已恢复"这条日志。
    //
    // 为什么必须在这里再打一遍（`lru.rs` / `s3fifo.rs` 内部已经各打一条 WARN）：
    //   ① 内部 WARN 的措辞（`cache.restore:`）随策略而变，脚本/运维要按
    //      `cache_policy` 猜前缀；这里给出**统一字段名**，两种策略一致；
    //   ② `last_restore_drops()` 是 trait 方法 ⇒ 无论 `lru` / `s3fifo`
    //      （含热切换外壳）都有值（2.1.19 只有 `LruCache` 有、而生产默认又是
    //      `tinylfu` ⇒ 实际路径观测不到；该策略已于 2.1.50 移除）；
    //   ③ 字段直接在**同一条** `缓存已恢复` 记录里 ⇒ 抓一条日志就能自证
    //      "旧格式被丢弃了多少条"，不需要扫多行。
    let (dropped_expired, dropped_legacy, dropped_failed) = resolver.cache().last_restore_drops();
    // **2.1.18（修复项 23）**：日志按**实际** `persist_ttl` 分叉 —— 旧实现无论取值都打印
    // "（persist_ttl=0 表示只按条目剩余 TTL 承接）"，与运行态不符（部署代理实测：
    // `persist_ttl=3600` 时仍打印这句，误导排查）。
    if persist_ttl > 0.0 {
        tracing::info!(
            count = arr.len(),
            persist_ttl = persist_ttl,
            dropped_expired = dropped_expired,
            dropped_legacy = dropped_legacy,
            dropped_failed = dropped_failed,
            "缓存已恢复: {}（**opt-in 统一 TTL**：恢复条目一律用 {}s 重新计时，可能超过原 TTL \
             —— 见 README「缓存持久化」）",
            path.display(),
            persist_ttl
        );
    } else {
        tracing::info!(
            count = arr.len(),
            persist_ttl = persist_ttl,
            dropped_expired = dropped_expired,
            dropped_legacy = dropped_legacy,
            dropped_failed = dropped_failed,
            "缓存已恢复: {}（persist_ttl=0：严格遵守文件里的**绝对到期时间**，停机时长计入 \
             TTL，已过期条目已丢弃）",
            path.display()
        );
    }
    // **2.1.19（修复项 1）**：只要真有旧格式记录被丢弃，这里**必定**再打一条 WARN
    // （与策略内部那条互为冗余 —— 冗余是刻意的：这条不依赖任何策略实现的自律）。
    if dropped_legacy > 0 {
        tracing::warn!(
            dropped_legacy = dropped_legacy,
            "**缓存文件是旧格式**：已按安全侧丢弃 {} 条（缺少绝对 `expires_at`，只有 \
             `remaining`）。这是**符合预期**的行为（旧条目不会被复活）；下一次落盘会写成新格式。",
            dropped_legacy
        );
    }
}

/// **2.1.29**：v1 全量 JSON 落盘（**逐字保留** 2.1.28 的 `save_cache`；v2 稳态不调用，
/// 只在 `EBPDNS_CACHE_FORMAT=v1` 紧急回滚模式或迁移失败时生效）。
pub(crate) async fn save_cache_v1(resolver: &Arc<Resolver>, path: &std::path::Path) {
    let now = ebpdns_server::telemetry::now_epoch();
    let path_owned = path.to_path_buf();
    let path_for_log = path.to_path_buf();
    // **2.1.25（B8 性能项：分块流式落盘）**
    //
    // 2.1.24 的实现分两步，**两步都在 async 线程上**做前半段：
    //   ① `resolver.cache().serialize(now)` —— 把**整表**建成 `Vec<Value>`
    //      （每条约 6 键的 `Map` + 若干 `String`），全程**持有缓存锁**；
    //   ② `serde_json::to_vec_pretty(&entries)` —— 再生成**整块** `Vec<u8>`；
    //   ③ 只有"把 body 写文件"这一步在 `spawn_blocking` 里。
    // 于是峰值内存 ≈ 表大小 × (Value 树 + 文本)，而且 ①② 直接占着 tokio 工作线程
    // 与缓存锁（周期落盘时数据面会让路）。
    //
    // 现在：整段搬进 `spawn_blocking`，内容由 `write_snapshot` **逐条**产出、
    // 经 64 KiB `BufWriter` 落盘 ⇒ 峰值内存 O(1)，async 工作线程不再参与序列化。
    // **磁盘字节与 2.1.24 逐字节相同**（`write_snapshot` 的契约，有单测钉死），
    // 崩溃安全窗口也相同（同一个 `write → fsync(file) → rename → fsync(dir)`，
    // 失败时不 rename、目标文件保持原样）。
    let cache = resolver.cache_arc();
    let res = tokio::task::spawn_blocking(move || {
        let mut wrote = 0u64;
        write_json_atomic_with(&path_owned, |w| {
            wrote = cache.write_snapshot(now, w)?;
            Ok(())
        })
        .map(|()| wrote)
    })
    .await;
    match res {
        Ok(Ok(n)) => tracing::info!(
            entries = n,
            "缓存已落盘（fsync 原子写）: {}",
            path.display()
        ),
        // **2.1.18（修复项 10）**：落盘失败以前是 `warn` —— 用户看到"重启后缓存没了"
        // 却在 journal 里搜不到 ERROR。现在**升级为 ERROR** 并给出排查点。
        Ok(Err(e)) => tracing::error!(
            "**缓存落盘失败**：{} —— {e}。请检查目录是否存在、运行用户是否有写权限\
             （systemd 需 `ReadWritePaths` 覆盖该目录）、磁盘是否已满",
            path_for_log.display()
        ),
        Err(e) => tracing::error!("缓存落盘任务 join 失败：{e}（缓存未写入磁盘）"),
    }
}

/* ---------------- tracing ---------------- */

/// 等待 SIGINT 或 SIGTERM（对齐 cli.py 信号优雅退出）。
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(
                "无法安装 SIGTERM 信号处理器: {e}（可能 fd 耗尽），服务继续运行但将无法优雅退出"
            );
            // **2.1.24**：`loop {}` 会被 `clippy::empty_loop` 告警（建议 `sleep` 或 `panic!`）。
            // 这里**必须**"永久挂起"而不是 panic / 空转：`shutdown_signal()` 是被
            // `tokio::select!` 等待的 future，只要它永不完成，服务就继续运行（这正是
            // "信号处理器装不上 ⇒ 不能优雅退出"的语义）。用 `pending()` 表达同一语义，
            // 且**不占 CPU**（`loop {}` 在单线程 executor 上会空转）。
            std::future::pending::<tokio::signal::unix::Signal>().await
        }
    };
    let mut int = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(
                "无法安装 SIGINT 信号处理器: {e}（可能 fd 耗尽），服务继续运行但将无法优雅退出"
            );
            // 同上：永久挂起但不空转。
            std::future::pending::<tokio::signal::unix::Signal>().await
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// **2.1.20（A-01）**：日志级别的来源与取值（**纯函数**，可单测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevelSource {
    /// `--log-level`（CLI，最高优先级）。
    Cli,
    /// `RUST_LOG` 环境变量。
    Env,
    /// 配置文件 `log_level`。
    Config,
    /// 内置默认 `info`。
    Default,
}

/// **2.1.20（A-01 修复）**：按**声明的**优先级选出日志级别：`CLI > 环境 > 配置 > 默认`。
///
/// 返回 `(来源, 取值)`，调用方把它交给 [`init_tracing`]。
/// 抽成纯函数是为了**可断言**：2.1.19 的反向回归（有配置键 ⇒ `RUST_LOG` 失效）
/// 正是"优先级只在注释里、没有任何单测"造成的。
fn pick_log_level(
    cli: Option<&str>,
    env: Option<&str>,
    cfg: Option<&str>,
) -> (LogLevelSource, String) {
    let nonempty = |s: Option<&str>| {
        s.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    if let Some(v) = nonempty(cli) {
        return (LogLevelSource::Cli, v);
    }
    if let Some(v) = nonempty(env) {
        return (LogLevelSource::Env, v);
    }
    if let Some(v) = nonempty(cfg) {
        return (LogLevelSource::Config, v);
    }
    (LogLevelSource::Default, "info".to_string())
}

/// **2.1.19（F-08）/ 2.1.20（A-01）**：初始化 tracing。
///
/// 优先级（**与 `pick_log_level` 和 README 完全一致**）：`--log-level`（CLI）>
/// `RUST_LOG`（环境）> 配置文件 `log_level` > 内置默认 `info`；`log_format` 同理
/// （`--log-format` > 配置 `log_format` > 内置默认 `plain`）。
///
/// **2.1.19 的反向回归（A-01，已修）**：那一版写成
/// `args.log_level.or(cfg_log_level)` + `Some(l) => EnvFilter::new(l)` ⇒
/// **只要配置文件里有 `log_level`（出厂模板恒有 `"info"`）`RUST_LOG` 就完全失效**。
/// 现在级别由 [`pick_log_level`] 决定并把来源打进启动日志，便于现场核对。
fn init_tracing(level: &str, src: LogLevelSource, fmt: Option<LogFormat>) {
    use tracing_subscriber::EnvFilter;
    // **2.2.3（P3-8）**：quinn 在连接被对端关闭/空闲回收时会以 WARN 打印底层
    // "connection lost / no incoming packets" 一类噪声（生产 2.2.2 journal 里与真实
    // DoH3 失败 WARN 混在一起，掩盖了后者）。这里**只调日志过滤**：quinn/quinn_proto
    // 固定压到 ERROR，不改变 QUIC 协议行为、也不改变 ebpdns 自己的 DoH3 失败 WARN
    // （`ebpdns_upstream::quic` 仍按原等级/节流打印分类原因）。
    // 若现场确需 quinn 细节，用 `RUST_LOG=quinn=debug` 会被本过滤覆盖 —— README
    // 「日志级别」一节已写明这是刻意的噪声抑制。
    let mut filter = EnvFilter::new(level);
    for directive in ["quinn=error", "quinn_proto=error"] {
        if let Ok(d) = directive.parse() {
            filter = filter.add_directive(d);
        }
    }
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match fmt {
        Some(LogFormat::Json) => builder.json().init(),
        _ => builder.init(),
    }
    tracing::info!(
        level = level,
        source = ?src,
        "ebpdns v{VERSION} 启动（日志级别来源：CLI > RUST_LOG > 配置 log_level > 默认 info）"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /* ===================================================================== */
    /* 2.1.23 · DEF-222-02（P0）：配置不可信 ⇒ 禁止落到默认生产 state_dir     */
    /* ===================================================================== */

    /// 一个**只属于本测试**的临时目录。
    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ebpdns-p023-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    /// **DEF-222-02**：`load_config` 必须**区分**"读到文件"与"文件坏了"。
    ///
    /// 2.1.22 只有一条 WARN + 默认配置，返回类型里**没有**任何东西能表达"这份配置
    /// 不可信" ⇒ 调用方无从 fail-closed。
    #[test]
    fn def222_02_load_config_reports_a_broken_file_as_broken() {
        let d = tmp_dir("cfgload");
        // ① 截断 JSON ⇒ FileBroken（不是"用默认值就完事"）。
        let broken = d.join("broken.json");
        std::fs::write(&broken, br#"{"api":"#).unwrap();
        let l = load_config(Some(&broken));
        assert_eq!(
            l.origin,
            ConfigOrigin::FileBroken,
            "截断的 config.json 必须是 FileBroken（2.1.22 只打 WARN 就当没事）"
        );
        // ② 显式给了 `--config` 但文件不存在 ⇒ 同样不可信（用户以为在读它）。
        let missing = d.join("nope.json");
        assert_eq!(load_config(Some(&missing)).origin, ConfigOrigin::FileBroken);
        // ③ 完全没有 `--config` ⇒ 全新安装（合法用默认值）。
        assert_eq!(load_config(None).origin, ConfigOrigin::NoFileFresh);
        // ④ 合法文件 ⇒ FileOk，且值就是文件里的（没有被默认值覆盖）。
        let good = d.join("good.json");
        std::fs::write(&good, br#"{"cache_size": 12345}"#).unwrap();
        let l = load_config(Some(&good));
        assert_eq!(l.origin, ConfigOrigin::FileOk);
        assert_eq!(l.cfg["cache_size"], json!(12345));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// **DEF-222-02**：配置不可信时**不得**占用"已有 `commit.json`"的目录（= 别人的状态目录）。
    #[test]
    fn def222_02_config_unusable_must_not_fall_back_to_a_live_state_dir() {
        let d = tmp_dir("statedir");
        let live = d.join("state");
        std::fs::create_dir_all(&live).unwrap();
        // "别人的状态目录"：里面有提交点。
        std::fs::write(live.join("commit.json"), b"{}").unwrap();

        // ① 显式给出目录 ⇒ 一律用它（哪怕配置不可信）。
        let got = main_state::resolve_state_dir_checked(
            &json!({}),
            Some(live.as_path()),
            main_state::StateDirOrigin::ConfigUnusable,
        )
        .expect("显式 --state-dir 必须无条件生效");
        assert_eq!(got, live);

        // ② 配置里**真的**给了 `state_dir` ⇒ 也是显式来源，用它。
        let got = main_state::resolve_state_dir_checked(
            &json!({"state_dir": live.display().to_string()}),
            None,
            main_state::StateDirOrigin::ConfigUnusable,
        )
        .expect("配置里给了 state_dir（且解析成功）⇒ 用它");
        assert_eq!(got, live);

        // ③ 配置不可信 + **没有**任何显式目录 + 默认目录里**已有** commit.json
        //    ⇒ **必须报错**（这正是审计实测的"隔离实例写生产状态目录"路径）。
        //
        // 用一个**临时**默认目录做不到（默认是写死的 `/var/lib/ebpdns/state`），
        // 因此这里直接针对真实默认路径断言"该判据存在且按 commit.json 是否存在开关"：
        // 若真实默认目录存在提交点，就必须报错；否则允许（全新安装）。
        let dflt = PathBuf::from(main_state::DEFAULT_STATE_DIR);
        let res = main_state::resolve_state_dir_checked(
            &json!({}),
            None,
            main_state::StateDirOrigin::ConfigUnusable,
        );
        if dflt.join("commit.json").exists() {
            let e = res.expect_err(
                "默认目录里已有提交点（= 别人的状态目录）时，配置不可信**必须**拒绝使用它",
            );
            assert!(
                e.reason.contains("commit.json") && e.reason.contains("拒绝"),
                "错误信息必须点名原因与结论：{}",
                e.reason
            );
        } else {
            assert_eq!(res.expect("无既有提交点 ⇒ 允许用默认值"), dflt);
        }

        // ④ 配置可信（`FileOk`）⇒ 即便默认目录里有提交点，也允许（单机单实例的正常重启）。
        assert_eq!(
            main_state::resolve_state_dir_checked(
                &json!({}),
                None,
                main_state::StateDirOrigin::Explicit
            )
            .expect("配置可信 ⇒ 允许默认值"),
            dflt
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /* ===================================================================== */
    /* 2.1.23 · DEF-222-03（P0）：state/ 独占 + 归属校验                      */
    /* ===================================================================== */

    /// **DEF-222-03 ①**：`state/.lock` 真的被 **`flock` 独占** ——
    /// 用**第二个 `fd`**（绕开进程内短路）验证"别人拿不到"。
    #[cfg(unix)]
    #[test]
    fn def222_03_state_lock_is_really_exclusive_at_the_fd_level() {
        use std::os::unix::io::AsRawFd;
        let d = tmp_dir("lock");
        let l = main_state::acquire_state_lock(&d).expect("首次取锁必须成功");
        let lp = l.path().to_path_buf();
        assert!(lp.is_file(), "锁文件必须被创建：{}", lp.display());
        let body = std::fs::read_to_string(&lp).unwrap_or_default();
        assert!(
            body.contains("pid=") && body.contains("host="),
            "锁文件必须写下持有者身份（pid/host）供诊断：{body:?}"
        );

        // 第二个 fd（**不是**进程内那条短路路径）必须拿不到 ⇒ 证明 flock 真的生效。
        let f2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lp)
            .expect("open lock");
        // 帮助函数内部已经 `unsafe`（`flock` 是 libc 调用）；这里不再套一层。
        let rc = main_state::test_flock_nonblocking(f2.as_raw_fd());
        assert_ne!(
            rc, 0,
            "同一把 `state/.lock` 的第二个 fd **必须**取锁失败（否则独占保护形同虚设）"
        );
        drop(f2);
        drop(l);
        // 释放之后必须又能取到（`flock` 在 fd 关闭时自动释放 ⇒ 不留"陈尸锁"）。
        let again = main_state::acquire_state_lock(&d).expect("释放后必须能重新取锁");
        drop(again);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// **DEF-222-03 ②**：`commit.json` 的 parts **不含**本实例 `cfg_path` ⇒ 判定"不是我的"。
    ///
    /// 这条挡的是 `flock` 挡不住的那一半：上一次是**别的实例**留下的状态目录
    ///（进程已退出、锁已释放，但提交点记的是别人的路径）。
    #[test]
    fn def222_03_commit_point_must_contain_our_own_cfg_path() {
        let d = tmp_dir("own");
        let state = d.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let other_cfg = d.join("other").join("config.json");
        std::fs::create_dir_all(other_cfg.parent().unwrap()).unwrap();
        let mine = d.join("etc").join("config.json");
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();

        let store = ebpdns_server::StateStore::open(&state, 2).expect("open");
        // 提交一份**只含别人 cfg_path** 的 part 集合。
        let mut plan = std::collections::BTreeMap::new();
        plan.insert(other_cfg.clone(), b"{}".to_vec());
        store
            .commit(&plan, "other-instance", 1000, 1)
            .expect("commit");

        // 用**我的** cfg_path 去对 ⇒ 必须不符（这就是"别人的状态目录"）。
        let e = main_state::commit_matches_own_cfg_path(&store, Some(&mine))
            .expect_err("提交点里没有本实例的 cfg_path ⇒ 必须判定不匹配");
        assert!(
            e.contains("另一个实例") && e.contains(&mine.to_string_lossy().to_string()),
            "错误信息必须点名『这是别人的状态目录』并给出判据：{e}"
        );
        // 用**它记录的**那个路径去对 ⇒ 匹配（说明判据不是"永远报错"）。
        main_state::commit_matches_own_cfg_path(&store, Some(&other_cfg))
            .expect("提交点里含该 cfg_path ⇒ 必须匹配");
        // 无提交点（Legacy）⇒ 不判定（交给迁移）。
        let empty_state = d.join("state2");
        let s2 = ebpdns_server::StateStore::open(&empty_state, 2).expect("open2");
        main_state::commit_matches_own_cfg_path(&s2, Some(&mine))
            .expect("没有提交点 ⇒ 无法判定，必须放行（Legacy 走迁移）");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// F28：`web_root` 取值优先级单测在 `ebpdns_server::state`（`static_root_of`，
    /// 启动注入与热重载告警共用实现）；这里只锁死本文件依赖的默认值口径。
    #[test]
    fn default_config_has_empty_web_root() {
        assert_eq!(default_config().get("web_root"), Some(&json!("")));
        // 默认配置 → 无外部磁盘根（发布包走嵌入资源）。
        assert_eq!(
            ebpdns_server::state::static_root_of(&default_config(), None),
            None
        );
    }

    /// **2.1.18（修复项 7）**：`default_config()` 的顶层键集必须与
    /// [`ebpdns_resolver::config::CONFIG_TOP_LEVEL_KEYS`]（**规范键集**）
    /// **逐键相等**。
    ///
    /// 为什么需要它：那份规范键集是"可写 / 只读"划分完备性门禁的参照物
    /// （见 `ebpdns-server` 的 `cfg_writable_covers_all_default_top_level_keys`）。
    /// 若新增配置键却忘了同步它，控制台可达性门禁就会**漏判** —— 本测试把
    /// "加键必须同时更新规范键集"变成硬约束。
    #[test]
    fn config_top_level_keys_are_a_superset_of_default_config() {
        use std::collections::BTreeSet;
        let dft = default_config();
        let actual: BTreeSet<String> = dft
            .as_object()
            .expect("default_config 必须是对象")
            .keys()
            .cloned()
            .collect();
        let spec: BTreeSet<String> = ebpdns_resolver::config::CONFIG_TOP_LEVEL_KEYS
            .iter()
            .map(|s| s.to_string())
            .collect();
        // ① 规范键集必须**包含** `default_config()` 的全部键（不漏键）。
        let missing: Vec<&String> = actual.difference(&spec).collect();
        assert!(
            missing.is_empty(),
            "default_config() 有而规范键集没有（漏登记 ⇒ 控制台可达性门禁会漏判）：{missing:?}"
        );
        // ② 规范键集里"多出来"的键必须**只能是**以下两类：
        //    ① 运行期注入的路径键（不进 `default_config()`，归只读桶）；
        //    ② **历史别名**（`apply_cfg` 真的读，但与权威名同义 ⇒ 不能同时出现在
        //       出厂配置里，否则同一状态有两个键、读写分叉）。
        //
        // **2.1.20（A-12）**：`cb_fails` / `cb_open_s`（`circuit_*` 的别名）与
        // `warmup_enabled` / `warmup_queries` / `warmup_timeout_ms`（`warmup.*` 对象的
        // 扁平别名）属第 ② 类 —— 它们此前连规范键集都没有，于是被报"未知键"。
        let allowed_extra = [
            "rule_local_file",
            "rule_sub_file",
            "cache_file",
            "cb_fails",
            "cb_open_s",
            "warmup_enabled",
            "warmup_queries",
            "warmup_timeout_ms",
        ];
        let extra: Vec<&String> = spec.difference(&actual).collect();
        let unexpected: Vec<&&String> = extra
            .iter()
            .filter(|k| !allowed_extra.contains(&k.as_str()))
            .collect();
        assert!(
            unexpected.is_empty(),
            "规范键集含既不在 default_config() 也不在允许的运行期注入键里的键：{unexpected:?}"
        );
    }

    /* ---------- 预配置（DoH/DoH3 服务器清单）契约 ---------- */
    /// 逐键 diff：`assert_eq!` 对 `Value` 的 Debug 输出是整块 JSON，真出现漂移时读不出
    /// 改了哪个键。这里给出「配置路径 → 两边取值」的可读清单。
    fn value_diffs(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
        match (a, b) {
            (Value::Object(ma), Value::Object(mb)) => {
                for (k, va) in ma {
                    match mb.get(k) {
                        Some(vb) => value_diffs(&format!("{path}.{k}"), va, vb, out),
                        None => out.push(format!("{path}.{k}: 仅 default_config() 有 = {va}")),
                    }
                }
                for (k, vb) in mb {
                    if !ma.contains_key(k) {
                        out.push(format!("{path}.{k}: 仅打包模板有 = {vb}"));
                    }
                }
            }
            (Value::Array(xa), Value::Array(xb)) => {
                if xa.len() != xb.len() {
                    out.push(format!("{path}: 数组长度 {} vs {}", xa.len(), xb.len()));
                }
                for (i, (va, vb)) in xa.iter().zip(xb.iter()).enumerate() {
                    value_diffs(&format!("{path}[{i}]"), va, vb, out);
                }
            }
            _ => {
                if a != b {
                    out.push(format!("{path}: {a} vs {b}"));
                }
            }
        }
    }

    /// 预配置上游清单：数量 / 唯一 id / 协议合法 / 组别 / 端口与路径契约。
    ///
    /// 这份清单既是 install.sh 装到 `/etc/ebpdns/config.json` 的内容，也是无配置文件时
    /// 的兜底；任何一条漂移都会让真机行为与「预配置」不一致，故逐字段锁死。
    ///
    /// **2.1.20（A-01）**：日志级别来源优先级必须是 **CLI > `RUST_LOG` > 配置 > 默认**。
    ///
    /// 审计 A-01 实测（2.1.19 的反向回归）：只要配置文件里有 `log_level`（出厂模板恒有
    /// `"info"`），`RUST_LOG=debug` **完全失效**（0 行 DEBUG）；删掉该键才有 1 行。
    /// 根因是把配置值塞进了"CLI 位置"再用 `EnvFilter::new` 直接吃下。
    /// 现在优先级由纯函数 [`pick_log_level`] 决定，本用例逐组钉死。
    #[test]
    fn a01_log_level_priority_is_cli_env_config_default() {
        use LogLevelSource::*;
        // CLI 最高（可覆盖环境与配置）。
        assert_eq!(
            pick_log_level(Some("warn"), Some("debug"), Some("trace")),
            (Cli, "warn".to_string())
        );
        // **关键回归点**：没有 CLI 时，**环境必须压过配置**（2.1.19 在这里反了）。
        assert_eq!(
            pick_log_level(None, Some("debug"), Some("info")),
            (Env, "debug".to_string()),
            "有配置项时 `RUST_LOG` 必须仍然生效（A-01 的反向回归点）"
        );
        // 环境缺失 → 用配置。
        assert_eq!(
            pick_log_level(None, None, Some("debug")),
            (Config, "debug".to_string())
        );
        // 三者皆无 → 内置默认 info。
        assert_eq!(
            pick_log_level(None, None, None),
            (Default, "info".to_string())
        );
        // 空串/空白等同"未提供"（否则空 `RUST_LOG` 会把级别吃成空过滤器）。
        assert_eq!(
            pick_log_level(Some("  "), Some(""), Some("debug")),
            (Config, "debug".to_string())
        );
        assert_eq!(
            pick_log_level(Some(""), Some(""), Some("")),
            (Default, "info".to_string())
        );
    }

    /// **2.1.20（A-03）**：启动期必须把越界整数键**夹取**到权威区间，使
    /// "启动接受的值" ≡ "写路径接受的值"（否则文件里一个坏值会让控制台此后**任何**保存都 400）。
    #[test]
    fn a03_startup_clamps_out_of_range_keys_to_the_authoritative_table() {
        // 审计 A-03 的决定性输入：`ttl=1000000`（后端区间 [0, 604800]）。
        let mut cfg = default_config();
        cfg["ttl"] = json!(1_000_000);
        cfg["cache_size"] = json!(8); // 低于下界 16
        cfg["health_check_interval"] = json!(100_000); // 高于上界 86400
        cfg["speed_interval_ms"] = json!(50); // 低于下界 100
        let fixed = clamp_out_of_range_config(&mut cfg);
        let mut keys: Vec<String> = fixed.iter().map(|(k, _, _)| k.clone()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "cache_size",
                "health_check_interval",
                "speed_interval_ms",
                "ttl"
            ],
            "四个越界键都必须被夹取并汇报"
        );
        assert_eq!(cfg["ttl"], json!(604_800));
        assert_eq!(cfg["cache_size"], json!(16));
        assert_eq!(cfg["health_check_interval"], json!(86_400));
        assert_eq!(cfg["speed_interval_ms"], json!(100));
        // **核心不变量**：夹取之后，写路径对**整份配置**不再有任何越界错误
        // ⇒ "启动成功 ⇒ 之后每次保存都能成功"。
        let errs = ebpdns_resolver::config::validate_write(&cfg);
        assert!(
            errs.is_empty(),
            "夹取后整份配置必须能通过写路径校验（否则控制台还是存不进去）：{errs:?}"
        );
        // 反向：合法值必须原样保留（不得误改）。
        let mut ok = default_config();
        ok["ttl"] = json!(300);
        assert!(
            clamp_out_of_range_config(&mut ok).is_empty(),
            "合法配置不得被改动"
        );
        assert_eq!(ok["ttl"], json!(300));
    }

    /// **2.1.20（A-14）**：程序自己注入的规则文件路径（`rule_local_file` / `rule_sub_file`）
    /// 必须在 `check-config` 的**已知键集**里 —— 否则 `check-config` 会对出厂模板报
    /// "未知键"，而这两个键是 `migrate_cfg` 自己写进去的（"自己的键自己不认识"）。
    #[test]
    fn a14_injected_rule_file_keys_are_known() {
        for k in ["rule_local_file", "rule_sub_file"] {
            assert!(
                ebpdns_resolver::config::CONFIG_TOP_LEVEL_KEYS.contains(&k),
                "`{k}` 由 `migrate_cfg` 注入，必须在规范键集里（否则 check-config 报未知键）"
            );
        }
    }

    /// **预设（2.2.6，来自 237 当前配置）**：出厂默认上游 = 237 现网 34 条，逐条同序；
    /// 29 enabled / 5 disabled；品牌分组、组内 DoH3 优先（见 docs/CONFIG-RECOMMENDED.md）。
    #[test]
    fn default_config_upstreams_contract() {
        let c = default_config();
        let ups = c
            .get("upstreams")
            .and_then(Value::as_array)
            .expect("upstreams 必须是数组");
        assert_eq!(
            ups.len(),
            34,
            "出厂预设 = 237 当前配置 34 条（29 enabled / 5 disabled）"
        );

        // 取值帮手：**必须**是带显式生命周期的 `fn` 而不是闭包——`|u: &Value, k: &str|`
        // 的返回引用无法与入参生命周期绑定（`error: lifetime may not live long enough`），
        // 会让整个 `cargo test` 在编译期就失败（`ebpdns` bin 的 test target 编不出来）。
        fn s<'a>(u: &'a Value, k: &str) -> &'a str {
            u.get(k).and_then(Value::as_str).unwrap_or("")
        }
        let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut n = [0usize; 4]; // doh3 / doh / udp / tcp
        for u in ups {
            let id = u.get("id").and_then(Value::as_str).expect("id 必须存在");
            assert!(ids.insert(id.to_string()), "id 重复: {id}");
            assert!(!s(u, "name").is_empty(), "{id}: name 不得为空");
            let proto = s(u, "proto");
            n[match proto {
                "doh3" => 0,
                "doh" => 1,
                "udp" => 2,
                "tcp" => 3,
                other => panic!("{id}: 非法 proto {other}"),
            }] += 1;
            let group = s(u, "group");
            assert!(
                group == "domestic" || group == "global",
                "{id}: 非法 group {group}（引擎词表只有 domestic/global）"
            );
            // `host` 是运行期连接目标 + TLS 证书名；`addr` 是 v1.9.162 契约字段名
            // （`/api/reprobe` 与 `/api/upstreams` 优先读它）——两者必须同值，否则
            // 「探针测的」与「解析时用的」会不是同一个地址。
            let host = s(u, "host");
            assert_eq!(host, s(u, "addr"), "{id}: host 与 addr 必须同值");
            assert!(!host.is_empty(), "{id}: host 不得为空");
            assert!(
                u.get("enabled").and_then(Value::as_bool).is_some(),
                "{id}: enabled 必须是布尔"
            );
            let port = u.get("port").and_then(Value::as_u64).expect("port");
            let url = s(u, "url");
            if proto == "doh" || proto == "doh3" {
                assert_eq!(port, 443, "{id}: DoH/DoH3 端口必须是 443");
                assert!(
                    url.starts_with('/') && !url.contains("://"),
                    "{id}: url 必须是路径（不得是完整 URL），实为 {url:?}"
                );
                // 规范化必须幂等：完整 URL 一旦进入 request-target / H3 `:path`，
                // 真实服务器会 100% 失败（历史缺陷：alidoh 0/16）。
                assert_eq!(
                    ebpdns_upstream::request_path(url, true),
                    url,
                    "{id}: request_path 规范化后必须与配置一致"
                );
            } else {
                assert_eq!(port, 53, "{id}: 明文协议端口必须是 53");
                assert_eq!(url, "", "{id}: 明文协议不得带 HTTP 路径");
            }
        }
        // 237 现网：7 条 DoH3 + 27 条 DoH，没有 udp/tcp。
        assert_eq!(
            n,
            [7, 27, 0, 0],
            "doh3/doh/udp/tcp 条数（237 现网：doh3 7 + doh 27；实得 {n:?}）"
        );

        // 顺序 = 237 `/api/config` 原序（品牌分组、组内 DoH3 优先），不得重排。
        let want_ids = [
            "ali-doh3",
            "ali-ip-doh3",
            "ali-ip2-doh3",
            "ali-doh",
            "ali-ip-doh",
            "ali-ip2-doh",
            "dnspod-1212-doh",
            "dnspod-ip-doh",
            "dnspod-doh",
            "cf-doh3",
            "cf-1.0.0.1-doh",
            "cf-doh",
            "cf-mozilla-doh",
            "google-doh3",
            "google-8.8.4.4-doh",
            "google-doh",
            "google-ip-doh",
            "quad9-doh3",
            "quad9-dns10-doh",
            "quad9-doh",
            "adguard-unfiltered-doh",
            "adguard-doh",
            "nextdns-doh3",
            "nextdns-doh",
            "360-doh",
            "opendns-doh",
            "hinet-doh",
            "mullvad-doh",
            "wikimedia-doh",
            "iij-doh",
            "libredns-doh",
            "cleanbrowsing-doh",
            "controld-doh",
            "dnssb-doh",
        ];
        let got_ids: Vec<&str> = ups
            .iter()
            .map(|u| u.get("id").and_then(Value::as_str).unwrap_or(""))
            .collect();
        assert_eq!(got_ids, want_ids, "出厂预设必须与 237 现网 34 条逐条同序");

        // 启用 / 禁用状态逐条锁死。
        let got_enabled: Vec<&str> = ups
            .iter()
            .filter(|u| u.get("enabled").and_then(Value::as_bool) == Some(true))
            .map(|u| s(u, "id"))
            .collect();
        assert_eq!(
            got_enabled,
            vec![
                "ali-doh3",
                "ali-ip-doh3",
                "ali-ip2-doh3",
                "ali-doh",
                "ali-ip-doh",
                "ali-ip2-doh",
                "dnspod-1212-doh",
                "dnspod-ip-doh",
                "cf-doh3",
                "cf-1.0.0.1-doh",
                "cf-doh",
                "cf-mozilla-doh",
                "google-8.8.4.4-doh",
                "google-doh",
                "google-ip-doh",
                "quad9-dns10-doh",
                "quad9-doh",
                "adguard-unfiltered-doh",
                "nextdns-doh3",
                "nextdns-doh",
                "360-doh",
                "opendns-doh",
                "hinet-doh",
                "mullvad-doh",
                "wikimedia-doh",
                "iij-doh",
                "libredns-doh",
                "cleanbrowsing-doh",
                "controld-doh",
            ],
            "启用集必须与 237 现网 29 条 enabled 一致"
        );
        let got_disabled: Vec<&str> = ups
            .iter()
            .filter(|u| u.get("enabled").and_then(Value::as_bool) == Some(false))
            .map(|u| s(u, "id"))
            .collect();
        assert_eq!(
            got_disabled,
            vec![
                "dnspod-doh",
                "google-doh3",
                "quad9-doh3",
                "adguard-doh",
                "dnssb-doh"
            ],
            "禁用集必须与 237 现网 5 条 disabled 一致"
        );

        let find = |id: &str| {
            ups.iter()
                .find(|u| u.get("id").and_then(Value::as_str) == Some(id))
                .unwrap_or_else(|| panic!("缺少上游 {id}"))
        };
        // IP 形态 DoH：host 用 IP（TLS 校验走 IP SAN，不发 SNI），路径固定 /dns-query。
        for (id, ip) in [
            ("ali-ip-doh3", "223.5.5.5"),
            ("ali-ip2-doh3", "223.6.6.6"),
            ("ali-ip-doh", "223.5.5.5"),
            ("ali-ip2-doh", "223.6.6.6"),
            ("dnspod-1212-doh", "1.12.12.12"),
            ("dnspod-ip-doh", "120.53.53.53"),
            ("cf-1.0.0.1-doh", "1.0.0.1"),
            ("google-8.8.4.4-doh", "8.8.4.4"),
            ("google-ip-doh", "8.8.8.8"),
        ] {
            assert_eq!(
                s(find(id), "host"),
                ip,
                "{id}: IP 形态 DoH 的 host 必须是 IP"
            );
            assert_eq!(
                s(find(id), "url"),
                "/dns-query",
                "{id}: 路径固定 /dns-query"
            );
        }
        for id in ["nextdns-doh3", "nextdns-doh"] {
            assert_eq!(
                s(find(id), "url"),
                "/4d5525",
                "{id}: NextDNS 订阅 ID 路径必须保留 /4d5525"
            );
        }
        assert_eq!(s(find("nextdns-doh"), "host"), "dns.nextdns.io");
        assert_eq!(s(find("nextdns-doh3"), "host"), "doh3.dns.nextdns.io");

        // 组别：国内 10 / 国外 24（合计 34）。
        let domestic = ups.iter().filter(|u| s(u, "group") == "domestic").count();
        let global = ups.iter().filter(|u| s(u, "group") == "global").count();
        assert_eq!((domestic, global), (10, 24), "国内/国外条数（10+24=34）");

        // 配置 JSON → ResolverConfig 的接线（键名兼容层）也必须成立。
        let rc = cfg_to_resolver(&c);
        assert_eq!(
            rc.cache_policy, "s3fifo",
            "cache_policy 必须生效为 s3fifo（2.1.49-p3 默认）"
        );
        assert_eq!(rc.cache_bytes, 268_435_456);
        assert_eq!(rc.max_entry_bytes, 65_536);
        assert_eq!(rc.upstreams.len(), 34);
        assert_eq!(rc.upstreams.iter().filter(|u| u.proto == "doh3").count(), 7);
        assert_eq!(rc.upstreams.iter().filter(|u| u.proto == "doh").count(), 27);
        assert_eq!(rc.upstreams.iter().filter(|u| u.proto == "udp").count(), 0);
        assert_eq!(rc.upstreams.iter().filter(|u| u.proto == "tcp").count(), 0);
        assert_eq!(rc.upstreams.iter().filter(|u| u.enabled).count(), 29);
        let nx = rc
            .upstreams
            .iter()
            .find(|u| u.id == "nextdns-doh")
            .expect("nextdns-doh 必须进 ResolverConfig");
        assert_eq!(nx.url, "/4d5525", "url 必须原样进 ResolverConfig");
        assert_eq!(
            rc.bootstrap_dns, "223.5.5.5:53",
            "2.1.19 出厂默认 bootstrap_dns = [\"223.5.5.5:53\"]，归一后必须是带 53 端口的 host:port"
        );
        assert!(
            rc.serve_stale && rc.prefetch && rc.fallback && rc.ipv4_first && rc.dnssec_0x20,
            "serve_stale/prefetch/fallback/ipv4_first/dnssec_0x20 都必须为真"
        );
        assert_eq!(rc.stale_ttl, 3600.0);
        assert_eq!(rc.ttl_min, 5, "2.1.19 起出厂默认 ttl_min = 5");
        assert_eq!(rc.ttl_max, 600, "出厂默认 ttl_max = 600");
        assert_eq!(rc.ttl, 600, "出厂默认 ttl = 600");
        assert_eq!(rc.neg_ttl_max, 300, "出厂默认 neg_ttl_max = 300");
        assert_eq!(rc.timeout_ms, 1500);
        assert_eq!(rc.max_parallel_upstreams, 4, "A/B：3 档 qps −1.6%");
        assert_eq!(rc.negative_mixed_policy, "nodata");
        assert_eq!(rc.hedge_after_ms, 300, "A/B：与 2.1.50 推荐值一致");
        assert!(rc.adaptive_parallel, "自适应并发默认开启（项 3）");
        assert!(rc.adaptive_timeout, "按上游自适应超时默认开启（项 4）");
        assert!((rc.adaptive_timeout_k - 8.0).abs() < 1e-9);
        assert_eq!(
            rc.adaptive_timeout_min_ms, rc.timeout_ms,
            "默认下限必须等于 timeout_ms（默认不收紧，零行为变更）"
        );
        assert_eq!(rc.circuit_open_max_s, 120.0, "熔断指数退避封顶（项 5）");
        assert_eq!(rc.circuit_fails, 3);
        assert_eq!(rc.circuit_open_s, 30.0);
        assert_eq!(
            rc.probe_timeout_ms, 0,
            "0 = 自动 min(probe, timeout)（项 2）"
        );
        assert_eq!(
            rc.effective_probe_timeout_ms(),
            1500,
            "默认探针超时收敛到 timeout_ms"
        );
        assert_eq!(rc.tls_min_version, "1.2");
        assert!(rc.ipv6);
        assert!(!rc.prefer_ipv4);
        assert!(rc.ipv4_first);
        assert_eq!(rc.udp_workers, 0);
        assert_eq!(rc.prefetch_trigger, 400.0);
        assert_eq!(rc.prefetch_target, 600.0);
        assert_eq!(rc.prefetch_max, 4096);
        assert_eq!(rc.prefetch_interval, 60.0);
    }

    /// 预配置一致性：`default_config()`（无配置文件时的兜底）必须与 install.sh 安装的
    /// `packaging/etc/ebpdns/config.json` **逐键一致**——两者漂移会产生「真机部署行为与
    /// 代码内默认值不同」且只在打包后才暴露的缺陷。
    #[test]
    fn default_config_matches_packaging_template() {
        let tpl: Value =
            serde_json::from_str(include_str!("../../../packaging/etc/ebpdns/config.json"))
                .expect("packaging/etc/ebpdns/config.json 必须是合法 JSON");
        let dft = default_config();
        let mut diffs = Vec::new();
        value_diffs("$", &dft, &tpl, &mut diffs);
        assert!(
            diffs.is_empty(),
            "default_config() 与打包模板漂移：\n{}",
            diffs.join("\n")
        );
    }

    /// **2.1.18（修复项 21）**：**新装后的 `/etc/ebpdns/config.json` 逐键 ==
    /// 包内模板 == `default_config()`**。
    ///
    /// 与 [`default_config_matches_packaging_template`] 的关系：那条只比较
    /// "代码默认 vs 包内模板"；本用例把**第三条腿**也钉住 —— `install.sh` 安装时
    /// 写盘的 `/etc/ebpdns/config.json` 就是**包内模板的原样拷贝**（`install.sh`
    /// 的 `install -m 0640 "$SRC/etc/ebpdns/config.json" ...`），因此"新装 == 模板"
    /// 属于安装脚本契约，必须在测试里显式声明，避免以后有人在 install.sh 里
    /// 做"字段裁剪/注入"而让三者漂移。
    ///
    /// 判据：
    /// ①`default_config()` 与模板逐键一致（同 `value_diffs`；重复断言一次是为了
    ///   让本用例单独跑也能定位）；
    /// ②模板本身**不含运行时元数据**（`rule_subscriptions[].count` /
    ///   `updated_at`），避免把"别人的订阅统计"带给新装用户；
    /// ③模板可被 `check-config` 判为合法（这里用 `validate_write` 做等价校验，
    ///   因为 `check-config` 的 CLI 分支不在 bin 单测的调用范围内）；
    #[test]
    fn new_install_config_matches_default_and_template() {
        let raw = include_str!("../../../packaging/etc/ebpdns/config.json");
        let tpl: Value = serde_json::from_str(raw).expect("模板必须是合法 JSON");
        let dft = default_config();

        // ① 三腿一致（代码默认 == 包内模板）。
        let mut diffs = Vec::new();
        value_diffs("$", &dft, &tpl, &mut diffs);
        assert!(
            diffs.is_empty(),
            "新装一致性失败（默认 vs 模板）：
{}",
            diffs.join(
                "
"
            )
        );

        // ② 不得携带运行时元数据。
        let subs = tpl
            .get("rule_subscriptions")
            .and_then(Value::as_array)
            .expect("rule_subscriptions 必须是数组");
        for (i, s) in subs.iter().enumerate() {
            assert!(
                s.get("count").is_none(),
                "rule_subscriptions[{i}] 不得写死 count（运行时元数据）"
            );
            assert!(
                s.get("updated_at").is_none(),
                "rule_subscriptions[{i}] 不得写死 updated_at（运行时元数据）"
            );
        }

        // ③ 模板必须通过"写路径"校验（与 `PUT /api/config`、`check-config` 同一份规则）。
        let errs = ebpdns_resolver::config::validate_write(&tpl);
        assert!(
            errs.is_empty(),
            "出厂模板必须通过 validate_write：
{}",
            errs.join(
                "
"
            )
        );

        // **2.1.50（推荐配置）**：persist_ttl=864000（本地保存 10 天）
        // 与 prefer_ipv4=false（开启 IPv6 时不得"有 A 就屏蔽 AAAA"）同为出厂默认。
        assert_eq!(
            tpl.get("persist_ttl").and_then(Value::as_f64),
            Some(864000.0),
            "2.1.50 起出厂默认 persist_ttl = 864000（本地保存 10 天）"
        );
        assert_eq!(
            tpl.get("prefer_ipv4").and_then(Value::as_bool),
            Some(false),
            "2.1.50 起出厂默认 prefer_ipv4 = false（与 ipv6=true 配套）"
        );
        assert_eq!(
            tpl.get("cache_size").and_then(Value::as_u64),
            Some(131072),
            "2.1.19 起出厂默认 cache_size = 131072（见 README「出厂默认的已知取舍」）"
        );
        assert_eq!(
            tpl.get("ttl_min").and_then(Value::as_u64),
            Some(5),
            "2.1.19 起出厂默认 ttl_min = 5"
        );
        // **2.1.50（推荐配置）**：兜底窗口 7 天 -> 1 小时（过期条目只留 1h，配合及时预取）。
        assert_eq!(
            tpl.get("stale_ttl").and_then(Value::as_u64),
            Some(3600),
            "2.1.50 起出厂默认 stale_ttl = 3600"
        );
    }

    /// F31 端到端：热重载刷新 `api.host` 后，**Origin/CSRF 判定基准立刻跟着变**。
    /// 手工改 `api.host` + `/api/reload` 不再沿用启动快照（旧行为：新 host 的合法
    /// 请求被 fail-closed 403）。
    #[test]
    fn reload_refreshes_security_basis_end_to_end() {
        use ebpdns_resolver::clock::RealClock;
        use ebpdns_resolver::config::ResolverConfig;
        use ebpdns_resolver::query::ScriptedQuerier;
        use ebpdns_resolver::Resolver as Res;
        use ebpdns_server::axum::http::{HeaderMap, HeaderValue};
        use ebpdns_server::security::{csrf_ok, origin_ok};
        use ebpdns_server::ServerTelemetry;

        fn hdr(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                // 用 `from_bytes` 而非 `from_static`：后者对非法 token 字节会 panic
                // （测试里若出现下划线等非 token 字符会直接崩测试进程）。
                if let (Ok(name), Ok(val)) = (
                    ebpdns_server::axum::http::HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    m.insert(name, val);
                }
            }
            m
        }

        let tel = Arc::new(ServerTelemetry::new());
        let q = ScriptedQuerier::new(|_n: &str, _t: &str, _d: u32| Vec::new());
        let resolver = Res::new(
            ResolverConfig::default(),
            tel.clone(),
            Arc::new(RealClock::default()),
            Arc::new(q),
        );
        let api_host = Arc::new(RwLock::new("127.0.0.1".to_string()));
        let st = AppState {
            resolver,
            cfg: Arc::new(RwLock::new(default_config())),
            cfg_path: None,
            telemetry: tel,
            api_host: api_host.clone(),
            api_port: 8353,
            web_root: None,
            restart: Arc::new(ebpdns_server::RestartSignal::default()),
            endpoints: Arc::new(RwLock::new(Vec::new())),
            on_reload: None,
            restart_notify: Arc::new(Notify::new()),
            udp_dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            applied: Arc::new(RwLock::new(json!({}))),
            state: Default::default(),
        };

        let new_cfg = json!({"api": {"host": "0.0.0.0", "port": 9999}});
        // 公网域名（非回环、非私有 TLD、非配置 host）→ 旧基准下不可信 → 拒绝。
        // 注意：不能用 `*.lan` 之类的私有 TLD 做「应被拒绝」的样本——参考实现
        // `_trusted_host` 对私有 TLD/无点短名**不做 DNS 解析即信任**（已接受的
        // LAN 信任边界），用它断言「拒绝」会与参考行为矛盾。
        let hdr_pub = hdr(&[
            ("Host", "example.com:8353"),
            ("Origin", "http://example.com:8353"),
        ]);
        assert!(!origin_ok(&st, &hdr_pub));
        assert!(!csrf_ok(&st, &hdr_pub, "", ""));

        // 热重载：刷新 api.host（此时进入 LAN 模式：origin==host 自洽 + 可信本地名）。
        let listen = json!({"udp": "127.0.0.1", "tcp": "127.0.0.1"});
        let updated = st.apply_runtime_cfg(&new_cfg, &listen);
        assert_eq!(updated, vec!["api.host"], "updated={updated:?}");
        assert_eq!(api_host.read().clone(), "0.0.0.0");
        // 端口不可热改：仍是 bind 端口。
        assert_eq!(st.api_port, 8353);
        // web_root 是启动期固定值（`Option<PathBuf>`）：不在热刷新范围内。
        assert_eq!(st.web_root, None);

        // 新基准（LAN 模式 = 配置 host 为未指定地址）下，同一私网名请求被接受。
        let headers = hdr(&[
            ("Host", "ebpdns.lan:8353"),
            ("Origin", "http://ebpdns.lan:8353"),
        ]);
        assert!(origin_ok(&st, &headers));
        assert!(csrf_ok(&st, &headers, "", ""));
    }

    /* ---------- F32: listen.udp6/tcp6 双栈监听 ---------- */

    /// `parse_listen_cfg` 对 `[::]` / `::` / `[::]:53` / `::1` / 裸 IPv4 / `host:port`
    /// 的解析口径（端口可内嵌；裸 IPv6 绝不按 `host:port` 切）。
    #[test]
    fn parse_listen_cfg_handles_ipv6_and_host_port() {
        for (raw, want_host, want_port) in [
            ("[::]", "::", None),
            ("[::]:53", "::", Some(53)),
            ("[::1]", "::1", None),
            ("[::1]:5353", "::1", Some(5353)),
            ("::", "::", None),
            ("::1", "::1", None),
            ("2001:db8::1", "2001:db8::1", None),
            ("0.0.0.0", "0.0.0.0", None),
            ("0.0.0.0:53", "0.0.0.0", Some(53)),
            ("127.0.0.1", "127.0.0.1", None),
            ("127.0.0.1:5353", "127.0.0.1", Some(5353)),
            ("dns.example:5353", "dns.example", Some(5353)),
        ] {
            assert_eq!(
                parse_listen_cfg(Some(raw)),
                (want_host.to_string(), want_port),
                "parse_listen_cfg({raw:?})"
            );
        }
        // 空/缺省 → 回环（历史默认，不变）。
        assert_eq!(parse_listen_cfg(None), ("127.0.0.1".to_string(), None));
        assert_eq!(
            parse_listen_cfg(Some("   ")),
            ("127.0.0.1".to_string(), None)
        );
    }

    /// `listen.udp6/tcp6`：键缺失 → **按 v4 主机智能映射**（**2.2.2 P1-02**：保留双栈、
    /// 回环 v4 只绑 `[::1]`）；`false`/`null`/`""` → 关闭（不监听 v6，**不告警**）；
    /// 显式地址/显式 `[::]` 永远优先。
    #[test]
    fn listen6_defaults_follow_v4_host_and_off_is_silent() {
        let none = json!({"listen": {"udp": "0.0.0.0:53", "tcp": "0.0.0.0:53"}});
        assert_eq!(listen_spec(&none, "udp6"), ListenSpec::Missing);
        assert_eq!(listen_spec(&none, "tcp6"), ListenSpec::Missing);
        // v4 wildcard ⇒ `[::]`（双栈默认保留）。
        let (h, p) = parse_listen6(&listen_spec(&none, "udp6"), "0.0.0.0").expect("启用 v6");
        assert_eq!((h.as_str(), p), ("::", None), "v4 wildcard ⇒ [::]");
        // v4 回环 ⇒ 只绑 `[::1]`（2.2.0 P1-02 的缺陷：此前这里是 [::]）。
        let (h, _) = parse_listen6(&listen_spec(&none, "tcp6"), "127.0.0.1").expect("启用 v6");
        assert_eq!(h, "::1", "v4 回环 ⇒ v6 只绑回环 [::1]");
        // **2.2.3（P2-B）**：非字面回环主机名也必须收敛到 `[::1]`（不是 [::]）。
        let (h, _) = parse_listen6(&listen_spec(&none, "udp6"), "localhost").expect("启用 v6");
        assert_eq!(h, "::1", "localhost 解析为 loopback ⇒ v6 只绑 [::1]");
        let (h, _) = parse_listen6(&listen_spec(&none, "tcp6"), "LOCALHOST").expect("启用 v6");
        assert_eq!(h, "::1", "主机名大小写不敏感");
        // v4 具体 LAN IP ⇒ `[::]`（双栈 LAN 服务）。
        let (h, _) = parse_listen6(&listen_spec(&none, "udp6"), "192.168.1.10").expect("启用 v6");
        assert_eq!(h, "::", "v4 具体地址 ⇒ [::]");

        for raw in [json!(null), json!(false), json!(""), json!("   ")] {
            let cfg = json!({"listen": {"udp6": raw.clone(), "tcp6": raw}});
            for k in ["udp6", "tcp6"] {
                assert_eq!(listen_spec(&cfg, k), ListenSpec::Off, "{k}={raw}");
                assert!(
                    parse_listen6(&listen_spec(&cfg, k), "127.0.0.1").is_none(),
                    "{k}={raw} 必须不监听（且不告警）"
                );
            }
        }

        // 显式地址优先；`true` = 启用 + 默认（按 v4 映射）。
        let cfg = json!({"listen": {"udp6": "[::1]:5353", "tcp6": true}});
        assert_eq!(
            parse_listen6(&listen_spec(&cfg, "udp6"), "0.0.0.0"),
            Some(("::1".to_string(), Some(5353)))
        );
        assert_eq!(
            parse_listen6(&listen_spec(&cfg, "tcp6"), "127.0.0.1"),
            Some(("::1".to_string(), None))
        );
        assert_eq!(
            parse_listen6(&listen_spec(&cfg, "tcp6"), "0.0.0.0"),
            Some(("::".to_string(), None))
        );
        // 显式 `[::]`（即便 v4 回环）按用户意图保留 —— 由 `check-config` 给 WARN。
        let cfg = json!({"listen": {"udp": "127.0.0.1:5353", "udp6": "[::]:5353"}});
        assert_eq!(
            parse_listen6(&listen_spec(&cfg, "udp6"), "127.0.0.1"),
            Some(("::".to_string(), Some(5353)))
        );

        // IPv4 侧：键缺失/显式关闭一律回退历史默认 127.0.0.1（不改变既有行为）。
        let cfg = json!({"listen": {"udp": false}});
        assert_eq!(
            parse_listen_any(&listen_spec(&cfg, "udp"), "127.0.0.1"),
            ("127.0.0.1".to_string(), None)
        );
        assert_eq!(
            parse_listen_any(&listen_spec(&cfg, "tcp"), "127.0.0.1"),
            ("127.0.0.1".to_string(), None)
        );
    }

    /// **2.2.2（P1-02）**：`listen_binds` 的四组实际绑定矩阵（部署后用 `ss` 复核同语义）。
    #[test]
    fn listen_binds_smart_dual_stack_matrix() {
        let args = Args::parse_from(["ebpdns"]);
        let v6_of = |cfg: &Value| -> Vec<SocketAddr> {
            let (u, _t) = listen_binds(cfg, &args);
            u.into_iter().filter(|a| a.is_ipv6()).collect()
        };
        // ① v4 回环 ⇒ v6 只有 [::1]:5353，**不得**出现 [::]:5353。
        let cfg =
            json!({"dns_port": 5353, "listen": {"udp": "127.0.0.1:5353", "tcp": "127.0.0.1:5353"}});
        let v6 = v6_of(&cfg);
        assert_eq!(
            v6,
            vec!["[::1]:5353".parse::<SocketAddr>().unwrap()],
            "回环 v4 ⇒ 仅 [::1]"
        );
        // ② v4 wildcard ⇒ [::] 双栈。
        let cfg =
            json!({"dns_port": 5353, "listen": {"udp": "0.0.0.0:5353", "tcp": "0.0.0.0:5353"}});
        assert_eq!(
            v6_of(&cfg),
            vec!["[::]:5353".parse::<SocketAddr>().unwrap()]
        );
        // ②b **2.2.3（P2-B）**：v4 写成 `localhost`（非字面回环主机名）⇒ 仍只绑 [::1]。
        let cfg =
            json!({"dns_port": 5353, "listen": {"udp": "localhost:5353", "tcp": "localhost:5353"}});
        let v6 = v6_of(&cfg);
        assert_eq!(
            v6,
            vec!["[::1]:5353".parse::<SocketAddr>().unwrap()],
            "localhost ⇒ 解析为 loopback ⇒ v6 只绑 [::1]（不得回退 [::]）"
        );
        // ③ v4 具体 LAN IP ⇒ [::] 双栈。
        let cfg = json!({"dns_port": 5353, "listen": {"udp": "192.168.0.10:5353", "tcp": "192.168.0.10:5353"}});
        assert_eq!(
            v6_of(&cfg),
            vec!["[::]:5353".parse::<SocketAddr>().unwrap()]
        );
        // ④ 显式 off ⇒ 完全不监听 v6。
        let cfg = json!({"dns_port": 5353, "listen": {"udp": "127.0.0.1:5353", "tcp": "127.0.0.1:5353", "udp6": false, "tcp6": "off"}});
        assert!(
            v6_of(&cfg).is_empty(),
            "显式 off 不得监听 v6（'off' 非法值需由 check-config 报错）"
        );
        // ⑤ 显式 [::1] 优先。
        let cfg =
            json!({"dns_port": 5353, "listen": {"udp": "127.0.0.1:5353", "udp6": "[::1]:5353"}});
        assert_eq!(
            v6_of(&cfg),
            vec!["[::1]:5353".parse::<SocketAddr>().unwrap()]
        );
        // ⑥ 显式 [::] 优先（即使 v4 回环）—— check-config 会 WARN。
        let cfg =
            json!({"dns_port": 5353, "listen": {"udp": "127.0.0.1:5353", "udp6": "[::]:5353"}});
        assert_eq!(
            v6_of(&cfg),
            vec!["[::]:5353".parse::<SocketAddr>().unwrap()]
        );
    }

    /// **2.2.2（P1-02）**：check-config 对「v4 回环 + 显式 v6 通配」给 WARN（不阻断）。
    #[test]
    fn check_config_warns_on_loopback_v4_with_v6_wildcard() {
        let cfg = json!({
            "config_version": CURRENT_CONFIG_VERSION,
            "dns_port": 5353,
            "listen": {"udp": "127.0.0.1:5353", "tcp": "127.0.0.1:5353",
                        "udp6": "[::]:5353", "tcp6": "[::]:5353"},
            "upstreams": [{"id": "u1", "proto": "udp", "host": "223.5.5.5"}]
        });
        let (warn, err) = validate_schema(&cfg);
        assert!(err.is_empty(), "显式双栈是合法配置，不得报 ERROR：{err:?}");
        let hits: Vec<&String> = warn
            .iter()
            .filter(|w| w.contains("所有 IPv6 接口"))
            .collect();
        assert_eq!(hits.len(), 2, "udp6/tcp6 各一条 WARN：{warn:?}");
        // 默认（键缺失、v4 回环）不得产生该 WARN（智能映射到 [::1]）。
        let cfg = json!({
            "config_version": CURRENT_CONFIG_VERSION,
            "dns_port": 5353,
            "listen": {"udp": "127.0.0.1:5353", "tcp": "127.0.0.1:5353"},
            "upstreams": [{"id": "u1", "proto": "udp", "host": "223.5.5.5"}]
        });
        let (warn, _err) = validate_schema(&cfg);
        assert!(
            !warn.iter().any(|w| w.contains("所有 IPv6 接口")),
            "回环 v4 + 缺省 v6 已自动收敛到 ::1，不应告警：{warn:?}"
        );
    }

    /// **2.2.2（P2-04）/ 2.2.3（P2-A）**：缺 `id/proto/host` 的旧上游 ⇒ 启动按兼容路径
    /// 补全/跳过 + WARN（不静默起不来）；缺 `proto` **不再默认 udp**：
    /// 只有明确 DoH 特征才补 `doh`，否则跳过；`check-config` 判据仍 ERROR。
    #[test]
    fn legacy_upstream_compat_auto_fills_but_check_config_still_errors() {
        let mut cfg = json!({"upstreams": [
            {"id": "ok", "proto": "udp", "host": "223.5.5.5"},
            {"proto": "doh", "host": "dns.alidns.com"},   // 缺 id → 用 host 补
            {"id": "bad2", "host": "1.1.1.1"},            // 缺 proto 且无 DoH 特征 ⇒ 跳过（P2-A）
            {"proto": "udp"}                              // 缺 host → 无法使用 ⇒ 跳过
        ]});
        // check-config 同源判据：升级前的严格结论仍是 ERROR（用户据此修复）。
        assert!(
            !validate_schema(&cfg).1.is_empty(),
            "check-config 必须仍报 ERROR（否则用户不知道配置要修）"
        );
        let warns = legacy_upstream_compat(&mut cfg);
        assert_eq!(
            warns.len(),
            3,
            "补 id + 跳过缺 proto + 跳过缺 host：{warns:?}"
        );
        assert!(warns.iter().all(|w| w.contains("check-config")));
        let ups = cfg["upstreams"].as_array().unwrap();
        assert_eq!(
            ups.len(),
            2,
            "缺 proto（无 DoH 特征）与缺 host 的条目都必须跳过"
        );
        assert_eq!(ups[1]["id"], "dns.alidns.com", "缺 id ⇒ 用 host 补");
        assert!(
            validate_schema(&cfg).1.is_empty(),
            "兼容后剩余配置必须能通过启动校验：{:?}",
            validate_schema(&cfg).1
        );
        // P2-A 反向：缺 proto + IP 字面量 + 非 443 ⇒ 绝不默认 udp。
        assert!(
            !cfg["upstreams"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["id"] == "bad2"),
            "无 DoH 特征的缺 proto 条目不得被补成 udp 后启动"
        );

        // 缺 proto 但带 DoH 特征 ⇒ 补 doh（避免静默降级成明文 DNS）：
        // 2.2.4/P2-A：任意非空 URL 路径（不再只认 /dns-query）/ port=443 /
        // host 或 addr 为 FQDN 且未显式写非 443 端口。
        let mut cfg = json!({"upstreams": [
            {"id": "d1", "host": "dns.google", "port": 443, "url": "/dns-query"},
            {"id": "d2", "host": "dns.alidns.com", "url": "/dns-query"},
            {"id": "d3", "host": "8.8.8.8", "url": "https://cloudflare-dns.com/dns-query"},
            {"id": "d4", "host": "dns.quad9.net"},
            {"id": "d5", "host": "8.8.4.4", "port": 8443, "url": "/custom-doh"},  // 任意路径
            {"id": "d6", "host": "9.9.9.9", "port": 8443, "url": "https://doh.example.net/resolve?x=1"}
        ]});
        let warns = legacy_upstream_compat(&mut cfg);
        assert_eq!(warns.len(), 6, "{warns:?}");
        let ups = cfg["upstreams"].as_array().unwrap();
        assert_eq!(ups.len(), 6, "六条都有明确 DoH 特征，不得跳过");
        for u in ups {
            assert_eq!(u["proto"], "doh", "明确 DoH 特征 ⇒ 补 doh：{u}");
        }
        assert!(
            warns.iter().all(|w| w.contains("proto=doh")),
            "WARN 必须如实说明补的是 doh（不能写 proto=udp）：{warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("url 带 DoH 路径")),
            "WARN 必须带证据（url 路径）：{warns:?}"
        );

        // **2.2.4（P2-A）边界：不得把明文误判成 DoH**。
        // 显式 port=53 / 853（明文/DoT 端口）+ 域名、无 URL 路径 ⇒ 跳过 + WARN；
        // 单标签主机名（localhost）也不算 DoH 特征。
        let mut cfg = json!({"upstreams": [
            {"id": "p1", "host": "dns.example.com", "port": 53},
            {"id": "p2", "host": "dns.example.com", "port": 853},
            {"id": "p3", "host": "localhost"},
            {"id": "p4", "host": "192.0.2.1"},
            {"id": "p5", "host": "dns.example.com", "port": 53, "url": "/dns-query"}
        ]});
        assert!(
            !validate_schema(&cfg).1.is_empty(),
            "check-config 对缺 proto 仍须 ERROR"
        );
        let warns = legacy_upstream_compat(&mut cfg);
        let ups = cfg["upstreams"].as_array().unwrap();
        assert_eq!(ups.len(), 1, "只有显式 URL 路径的 p5 可推断为 DoH：{ups:?}");
        assert_eq!(ups[0]["id"], "p5");
        assert_eq!(ups[0]["proto"], "doh", "URL 路径是最强证据（即使 port=53）");
        assert_eq!(warns.len(), 5, "4 条跳过 + 1 条补全：{warns:?}");
        assert!(
            warns.iter().filter(|w| w.contains("跳过")).count() == 4,
            "显式明文端口/单标签/无特征 IP 必须跳过：{warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("port=53")),
            "WARN 必须指出显式明文端口：{warns:?}"
        );

        // 直接单测推断函数（证据等级）。
        let obj = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            doh_inference_reason(&obj(json!({"host": "1.1.1.1", "url": "/doh"}))),
            Some("url 带 DoH 路径")
        );
        assert_eq!(
            doh_inference_reason(&obj(json!({"host": "dns.example.com", "port": 53}))),
            None
        );
        assert_eq!(
            doh_inference_reason(&obj(json!({"host": "dns.example.com"}))),
            Some("host 为域名")
        );
        assert_eq!(
            doh_inference_reason(&obj(json!({"host": "localhost"}))),
            None
        );
        assert_eq!(
            doh_inference_reason(&obj(json!({"host": "1.1.1.1", "url": "https://x/y"}))),
            Some("url 带 DoH 路径")
        );
        // `addr` 与 `host` 同权（旧配置两种字段名都有）。
        assert_eq!(
            doh_inference_reason(&obj(json!({"addr": "dns.example.org"}))),
            Some("host 为域名")
        );

        // 负例：还有其它真实错误 ⇒ 不做兼容（保持 fail-closed）。
        let mut cfg =
            json!({"cache_policy": "lru", "upstreams": [{"proto": "udp", "host": "1.1.1.1"}]});
        let before = cfg.clone();
        assert!(legacy_upstream_compat(&mut cfg).is_empty());
        assert_eq!(cfg, before, "有其它错误时不得改写配置");

        // 负例：全部上游都缺 host ⇒ 不做兼容（避免"起来了但没有任何上游"）。
        let mut cfg = json!({"upstreams": [{"proto": "udp"}]});
        let before = cfg.clone();
        assert!(legacy_upstream_compat(&mut cfg).is_empty());
        assert_eq!(cfg, before);
    }

    /// **2.3.0（P2-01）**：只有「缺 `allow_private_ip` 键 + 私网**字面量**」进入内存
    /// overlay；显式 false / 公网 / 禁用 / 显式 true 一律不动，且 **cfg 逐字节不变**。
    #[test]
    fn compat_overlay_only_for_missing_key_private_literal() {
        let cfg = json!({"upstreams": [
            {"id": "local", "proto": "udp", "host": "127.0.0.1", "port": 53},
            {"id": "lan", "proto": "udp", "addr": "10.1.2.3", "port": 53, "enabled": true},
            {"id": "deny", "proto": "udp", "host": "192.168.1.1", "port": 53, "allow_private_ip": false},
            {"id": "pub", "proto": "udp", "host": "8.8.8.8", "port": 53},
            {"id": "off", "proto": "udp", "host": "192.168.2.1", "port": 53, "enabled": false},
            {"id": "allowed", "proto": "udp", "host": "172.16.0.1", "port": 53, "allow_private_ip": true}
        ]});
        let before = cfg.clone();
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(0), false);
        let overlay = build_compat_overlay(&hits);
        assert_eq!(overlay.len(), 2, "只应覆盖 local + lan：{hits:?}");
        assert!(
            hits.iter().any(
                |h| h.id == "deny" && matches!(h.kind, UpstreamCompatKind::ExplicitDeny { .. })
            ),
            "显式 false 必须单独归类（只 WARN，不自动允许）：{hits:?}"
        );
        assert!(
            !hits
                .iter()
                .any(|h| h.id == "pub" || h.id == "off" || h.id == "allowed"),
            "公网/禁用/显式 true 不得产生命中：{hits:?}"
        );
        let mut rc = cfg_to_resolver(&cfg);
        assert_eq!(overlay.apply(&mut rc, &cfg), 2);
        assert_eq!(cfg, before, "overlay 只作用于 ResolverConfig，绝不改写 cfg");
        let deny = rc.upstreams.iter().find(|u| u.id == "deny").unwrap();
        assert!(!deny.allow_private_ip, "显式 false 必须保持拒绝");
        let local = rc.upstreams.iter().find(|u| u.id == "local").unwrap();
        assert!(local.allow_private_ip, "缺键 + 私网字面量进入 overlay");
        let public = rc.upstreams.iter().find(|u| u.id == "pub").unwrap();
        assert!(!public.allow_private_ip);
        // 幂等：第二次 apply 不再计数（已放开的条目仍为 true）。
        assert_eq!(overlay.apply(&mut rc, &cfg), 0);
    }

    /// **2.3.0（P2-01）**：启动期 overlay 在用户后来把键写成显式 false 时
    /// **不得覆盖**（模拟热重载复用启动 overlay 的场景）。
    #[test]
    fn compat_overlay_never_overrides_explicit_false() {
        let startup_cfg = json!({"upstreams": [
            {"id": "local", "proto": "udp", "host": "127.0.0.1", "port": 53}
        ]});
        let hits = scan_upstream_connection_compat(&startup_cfg, Duration::from_millis(0), false);
        let overlay = build_compat_overlay(&hits);
        let after = json!({"upstreams": [
            {"id": "local", "proto": "udp", "host": "127.0.0.1", "port": 53, "allow_private_ip": false}
        ]});
        let mut rc = cfg_to_resolver(&after);
        assert_eq!(overlay.apply(&mut rc, &after), 0);
        assert!(
            !rc.upstreams[0].allow_private_ip,
            "显式 false 必须压过启动期 overlay"
        );
        // host 变化同样不匹配（id 相同也不行）。
        let moved = json!({"upstreams": [
            {"id": "local", "proto": "udp", "host": "127.0.0.2", "port": 53}
        ]});
        let mut rc2 = cfg_to_resolver(&moved);
        assert_eq!(overlay.apply(&mut rc2, &moved), 0);
    }

    /// **2.3.1（P3-01）**：主机名解析到私网 ⇒ 仅内存 overlay（2.3.0 的 "warn only" 已按
    /// P3-01 恢复为 2.2.9 的自动兼容语义）；overlay **不修改 cfg**（磁盘/订阅刷新/PUT
    /// 都不会因此写出 `allow_private_ip=true`）。
    #[test]
    fn resolved_private_hostname_is_warn_only() {
        let cfg = json!({"upstreams": [
            {"id": "lh", "proto": "udp", "host": "localhost", "port": 53}
        ]});
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(2_000), true);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(
            matches!(
                hits[0].kind,
                UpstreamCompatKind::ResolvedPrivateMissingKey(_)
            ),
            "localhost 必须解析到私网并归为 ResolvedPrivateMissingKey：{:?}",
            hits[0].kind
        );
        assert_eq!(
            build_compat_overlay(&hits).len(),
            1,
            "2.3.1（P3-01）：解析到私网必须进入仅内存 overlay"
        );
        assert!(
            cfg["upstreams"][0].get("allow_private_ip").is_none(),
            "overlay 不得把 allow_private_ip 写进 cfg：{cfg}"
        );
    }

    /// **2.3.0（P3-01）**：热重载路径（`resolve=false`）**完全不做 DNS** ——
    /// 无法解析的主机名不产生 Unresolved 命中，也不会拖慢调用（锁内零 DNS）。
    #[test]
    fn reload_scan_has_no_dns_and_no_unresolved_noise() {
        let cfg = json!({"upstreams": [
            {"id": "nx", "proto": "udp", "host": "no-such-host-230.invalid", "port": 53}
        ]});
        let t0 = Instant::now();
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(0), false);
        assert!(hits.is_empty(), "热重载不得产生 DNS 命中：{hits:?}");
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "热重载扫描必须是纯字面量判定（无 DNS 等待），实际 {:?}",
            t0.elapsed()
        );
    }

    /// **2.3.0（P3-01/P3-04）**：启动加载对**无法解析**的主机名**不阻断**、不自动允许。
    #[test]
    fn startup_scan_unresolvable_is_warn_only() {
        let cfg = json!({"upstreams": [
            {"id": "nx", "proto": "udp", "host": "no-such-host-229.invalid", "port": 53}
        ]});
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(1_500), true);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(matches!(
            hits[0].kind,
            UpstreamCompatKind::UnresolvedMissingKey(_)
        ));
        assert_eq!(build_compat_overlay(&hits).len(), 0);
    }

    /// **2.3.0（P3-05）**：旧 `host:port`（IPv4/hostname/[v6]:port）被识别为独立类别，
    /// **不再当 hostname 做 DNS**（即使 resolve=true 也不会出现 Unresolved）。
    #[test]
    fn legacy_host_port_is_recognized_not_dns() {
        let cfg = json!({"upstreams": [
            {"id": "legacy4", "proto": "udp", "host": "1.1.1.1:53"},
            {"id": "legacy6", "proto": "udp", "host": "[2001:db8::1]:53"},
            {"id": "legacyname", "proto": "udp", "host": "dns.example.com:5353"}
        ]});
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(1_500), true);
        assert_eq!(hits.len(), 3, "{hits:?}");
        let ports: Vec<u16> = hits
            .iter()
            .map(|h| match h.kind {
                UpstreamCompatKind::LegacyHostWithPort { embedded_port } => embedded_port,
                ref other => panic!("{other:?} 必须是 LegacyHostWithPort"),
            })
            .collect();
        assert_eq!(ports, vec![53, 53, 5353]);
        assert!(
            !hits
                .iter()
                .any(|h| matches!(h.kind, UpstreamCompatKind::UnresolvedMissingKey(_))),
            "旧 host:port 不得再被当 hostname 解析（噪声源）：{hits:?}"
        );
        assert_eq!(split_legacy_host_port("8.8.8.8"), None, "纯 IP 不算");
        assert_eq!(split_legacy_host_port("2001:db8::1"), None, "纯 v6 不算");
        assert_eq!(
            split_legacy_host_port("dns.example.com:0"),
            None,
            "端口 0 不算"
        );
    }

    /// **2.3.0（P2-01）/ 2.3.1（P3-01/P3-05）**：overlay 必须真正传进 `ResolverConfig`
    /// （连接层判据），且公网上游不被放开。
    #[test]
    fn compat_overlay_reaches_resolver_config() {
        let cfg = json!({
            "listen": {"udp": "127.0.0.1:0", "tcp": "127.0.0.1:0"},
            "upstreams": [
                {"id": "local", "proto": "udp", "host": "127.0.0.1", "port": 53},
                {"id": "pub", "proto": "udp", "host": "8.8.8.8", "port": 53}
            ]
        });
        let overlay = build_compat_overlay(&scan_upstream_connection_compat(
            &cfg,
            Duration::from_millis(0),
            false,
        ));
        assert_eq!(overlay.len(), 1);
        let mut rc = cfg_to_resolver(&cfg);
        assert_eq!(overlay.apply(&mut rc, &cfg), 1);
        let local = rc
            .upstreams
            .iter()
            .find(|u| u.id == "local")
            .expect("local upstream");
        assert!(local.allow_private_ip, "overlay 必须进入 ResolverConfig");
        let public = rc
            .upstreams
            .iter()
            .find(|u| u.id == "pub")
            .expect("pub upstream");
        assert!(!public.allow_private_ip, "公网上游不得被放开");
    }

    /// **2.3.1（P3-01）**：缺 `allow_private_ip` 键 + **主机名解析到私网** ⇒ 恢复
    /// 2.2.9 的**仅内存 overlay 自动兼容**（不写盘），显式 `false` 仍然只 WARN。
    /// `check-config` 的说法必须与启动一致。
    #[test]
    fn p3_01_hostname_resolved_private_gets_memory_overlay() {
        let cfg = json!({"upstreams": [
            {"id": "hp", "proto": "udp", "host": "localhost", "port": 53}
        ]});
        let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(2_000), true);
        assert!(
            hits.iter()
                .any(|h| matches!(h.kind, UpstreamCompatKind::ResolvedPrivateMissingKey(_))),
            "localhost 必须解析到私网并命中：{hits:?}"
        );
        let overlay = build_compat_overlay(&hits);
        assert_eq!(overlay.len(), 1, "P3-01：解析到私网也必须进入 overlay");
        let mut rc = cfg_to_resolver(&cfg);
        assert_eq!(overlay.apply(&mut rc, &cfg), 1);
        assert!(rc.upstreams[0].allow_private_ip);

        // 显式 false：尊重显式拒绝，overlay 不得包含、apply 不得放开。
        let deny = json!({"upstreams": [
            {"id": "hp", "proto": "udp", "host": "localhost", "port": 53,
             "allow_private_ip": false}
        ]});
        let hits2 = scan_upstream_connection_compat(&deny, Duration::from_millis(2_000), true);
        let overlay2 = build_compat_overlay(&hits2);
        assert_eq!(overlay2.len(), 0, "显式 false 不得进入 overlay");
        let mut rc2 = cfg_to_resolver(&deny);
        assert_eq!(overlay2.apply(&mut rc2, &deny), 0);
        assert!(!rc2.upstreams[0].allow_private_ip);

        // check-config 必须说"启动会仅内存自动兼容"（与启动同源）。
        let w = check_config_connection_warns(&cfg, false);
        assert!(
            w.iter().any(|x| x.contains("hp") && x.contains("仅内存")),
            "check-config 文案必须与启动语义一致：{w:?}"
        );
    }

    /// **2.3.1（P3-05）**：overlay 以 `host + port` 为稳定键 —— **无 id** 与**重复 id**
    /// 的上游都能兼容，且显式 `false` 只作用于它自己那条（不误伤同 id 的另一条）。
    #[test]
    fn p3_05_overlay_handles_missing_and_duplicate_ids_without_cross_hit() {
        let cfg = json!({"upstreams": [
            {"proto": "udp", "host": "127.0.0.1", "port": 5301},
            {"id": "dup", "proto": "udp", "host": "10.0.0.1", "port": 53},
            {"id": "dup", "proto": "udp", "host": "10.0.0.2", "port": 53}
        ]});
        let overlay = build_compat_overlay(&scan_upstream_connection_compat(
            &cfg,
            Duration::from_millis(0),
            false,
        ));
        assert_eq!(overlay.len(), 3, "无 id / 重复 id 都必须进入 overlay");
        let mut rc = cfg_to_resolver(&cfg);
        assert_eq!(overlay.apply(&mut rc, &cfg), 3);
        assert!(rc.upstreams.iter().all(|u| u.allow_private_ip));

        // 只给 10.0.0.2 显式 false：同 id 的 10.0.0.1 仍应被兼容，10.0.0.2 不得放开。
        let cfg2 = json!({"upstreams": [
            {"proto": "udp", "host": "127.0.0.1", "port": 5301},
            {"id": "dup", "proto": "udp", "host": "10.0.0.1", "port": 53},
            {"id": "dup", "proto": "udp", "host": "10.0.0.2", "port": 53,
             "allow_private_ip": false}
        ]});
        let overlay2 = build_compat_overlay(&scan_upstream_connection_compat(
            &cfg2,
            Duration::from_millis(0),
            false,
        ));
        let mut rc2 = cfg_to_resolver(&cfg2);
        assert_eq!(overlay2.apply(&mut rc2, &cfg2), 2);
        assert!(rc2.upstreams[0].allow_private_ip, "无 id 条目必须兼容");
        assert!(rc2.upstreams[1].allow_private_ip, "10.0.0.1 仍是缺键");
        assert!(!rc2.upstreams[2].allow_private_ip, "显式 false 不得被覆盖");
        // 幂等：已放开的不会重复计数。
        assert_eq!(overlay2.apply(&mut rc2, &cfg2), 0);
    }

    /// **2.3.2（P2-01）**：缺省端口只有**一个来源**（按协议），扫描/overlay/显式键集合/
    /// `cfg_to_resolver` 共用 —— DoH/DoH3 缺 `port` 的私网上游必须让 overlay 命中，
    /// 不允许再出现"WARN 说已兼容、连接层按 443 仍拒绝"。
    #[test]
    fn p2_01_doh_default_port_is_shared_by_scan_overlay_and_resolver() {
        assert_eq!(default_upstream_port("doh"), 443);
        assert_eq!(default_upstream_port("DoH3"), 443);
        assert_eq!(default_upstream_port("dot"), 853);
        assert_eq!(default_upstream_port("doq"), 853);
        assert_eq!(default_upstream_port("udp"), 53);
        assert_eq!(default_upstream_port("tcp"), 53);
        assert_eq!(default_upstream_port("bogus"), 53);

        for proto in ["doh", "doh3"] {
            let cfg = json!({"upstreams": [
                {"id": "priv", "proto": proto, "host": "127.0.0.1"} // 合法：不写 port
            ]});
            let hits = scan_upstream_connection_compat(&cfg, Duration::from_millis(0), false);
            assert_eq!(hits.len(), 1, "{proto}: {hits:?}");
            assert_eq!(
                hits[0].port, 443,
                "{proto}: 缺 port 的 DoH/DoH3 端口键必须是 443（与连接层同源）"
            );
            let mut rc = cfg_to_resolver(&cfg);
            assert_eq!(rc.upstreams[0].port, 443, "{proto}: 连接层端口");
            let overlay = build_compat_overlay(&hits);
            assert_eq!(overlay.apply(&mut rc, &cfg), 1, "{proto}: overlay 必须命中");
            assert!(rc.upstreams[0].allow_private_ip);
            let warns = check_config_connection_warns(&cfg, true);
            assert!(
                warns
                    .iter()
                    .any(|w| w.contains("priv") && w.contains("仅内存")),
                "{proto}: check-config 必须与启动同结论：{warns:?}"
            );
        }

        // 显式端口行为不变（DoH 非默认端口）。
        let explicit = json!({"upstreams": [
            {"id": "e", "proto": "doh", "host": "10.0.0.1", "port": 44443}
        ]});
        let hits = scan_upstream_connection_compat(&explicit, Duration::from_millis(0), false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].port, 44443, "显式 port 必须原样使用");
        let mut rc = cfg_to_resolver(&explicit);
        assert_eq!(rc.upstreams[0].port, 44443);
        assert_eq!(build_compat_overlay(&hits).apply(&mut rc, &explicit), 1);
    }

    /// **2.3.2（P3-03）/ 2.3.3（P3-02）**：只有**本地名**（无点单标签 / `.local` / `.lan` /
    /// `.internal` / `.home.arpa` / `.localhost`）解析到私网才进入 overlay；公网 FQDN 只
    /// WARN（不 overlay，防 rebinding）。
    #[test]
    fn p3_03_only_local_names_get_private_overlay() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "intranet",
            "printer.local",
            "dns.lan",
            "x.internal",
            "router.home.arpa",
            "a.b.home.arpa",
            // **2.3.3（P3-02）**：RFC 6761 的 `.localhost` 后缀。
            "foo.localhost",
            "dns.localhost.",
            "APP.LOCALHOST",
        ] {
            assert!(is_local_upstream_hostname(host), "{host} 必须判定为本地名");
        }
        for host in [
            "rebind.example",
            "example.com",
            "foo.local.evil.com",
            "localhost.example",
            "a.lan.example",
            // 只有**后缀** `.localhost` 才算；`foo.localhost.evil.com` 不是。
            "foo.localhost.evil.com",
            "",
        ] {
            assert!(!is_local_upstream_hostname(host), "{host:?} 不是本地名");
        }

        let ips = vec!["127.0.0.1".parse().unwrap()];
        assert!(matches!(
            classify_resolved_private("localhost", ips.clone()),
            UpstreamCompatKind::ResolvedPrivateMissingKey(_)
        ));
        assert!(matches!(
            classify_resolved_private("rebind.example", ips.clone()),
            UpstreamCompatKind::PublicResolvedPrivateMissingKey(_)
        ));

        // overlay 只收本地名；公网 FQDN 即便解析到私网也不得被自动允许。
        let hits = vec![
            UpstreamCompatHit {
                index: 0,
                id: "lh".into(),
                addr: "localhost".into(),
                port: 53,
                kind: classify_resolved_private("localhost", ips.clone()),
            },
            UpstreamCompatHit {
                index: 1,
                id: "rb".into(),
                addr: "rebind.example".into(),
                port: 53,
                kind: classify_resolved_private("rebind.example", ips.clone()),
            },
        ];
        assert_eq!(
            build_compat_overlay(&hits).len(),
            1,
            "只有本地名进入 overlay"
        );
        let cfg = json!({"upstreams": [
            {"id": "lh", "proto": "udp", "host": "localhost", "port": 53},
            {"id": "rb", "proto": "udp", "host": "rebind.example", "port": 53}
        ]});
        let mut rc = cfg_to_resolver(&cfg);
        assert_eq!(build_compat_overlay(&hits).apply(&mut rc, &cfg), 1);

        // **2.3.3（P3-02）**：`foo.localhost` 必须与 `localhost` 同结论 —— 本地名 ⇒ overlay
        // 命中且 `allow_private_ip` 被放开；公网 FQDN 仍只 WARN、不 overlay。
        assert!(matches!(
            classify_resolved_private("foo.localhost", ips.clone()),
            UpstreamCompatKind::ResolvedPrivateMissingKey(_)
        ));
        let p3_02_cfg = json!({"upstreams": [
            {"id": "lh", "proto": "udp", "host": "foo.localhost", "port": 53},
            {"id": "rb", "proto": "udp", "host": "rebind.example", "port": 53}
        ]});
        let p3_02_hits = vec![
            UpstreamCompatHit {
                index: 0,
                id: "lh".into(),
                addr: "foo.localhost".into(),
                port: 53,
                kind: classify_resolved_private("foo.localhost", ips.clone()),
            },
            UpstreamCompatHit {
                index: 1,
                id: "rb".into(),
                addr: "rebind.example".into(),
                port: 53,
                kind: classify_resolved_private("rebind.example", ips.clone()),
            },
        ];
        let overlay = build_compat_overlay(&p3_02_hits);
        assert_eq!(overlay.len(), 1, "foo.localhost 必须进入 overlay（P3-02）");
        let mut rc = cfg_to_resolver(&p3_02_cfg);
        assert_eq!(overlay.apply(&mut rc, &p3_02_cfg), 1);
        assert!(
            rc.upstreams[0].allow_private_ip,
            "foo.localhost 必须被自动兼容（P3-02）"
        );
        assert!(!rc.upstreams[1].allow_private_ip, "公网 FQDN 仍不得放开");
    }

    /// **2.3.3（P3-03）**：列出 `dir` 下所有启动备份文件名（排序，便于断言）。
    fn startup_backups(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("config.json.bak."))
            .collect();
        v.sort();
        v
    }

    /// 造一份"已符合 v4 形状"的完整配置（`default_config()` + 运行期路径键 + 文件落盘）。
    fn write_complete_v4_config(root: &std::path::Path) -> (Value, std::path::PathBuf, Vec<u8>) {
        let cfg_path = root.join("config.json");
        let mut cfg = default_config();
        cfg["rule_local_file"] = json!(root.join("rules_local.json").display().to_string());
        cfg["rule_sub_file"] = json!(root.join("rules_sub.json").display().to_string());
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();
        (cfg, cfg_path, bytes)
    }

    /// **2.3.3（P3-03）**：已是 v4 但残留旧 `host:port` ⇒ 每次启动都**幂等归一**，并在
    /// 归一前生成 `config.json.bak.v4-<ts>`；归一后（模拟 state 首次提交）再启动 ⇒
    /// 0 变更、0 新备份。
    #[test]
    fn p3_03_v4_legacy_host_port_normalized_and_backed_up() {
        let root = mig_tmp("p303-v4hp");
        let (mut cfg, cfg_path, _original) = write_complete_v4_config(&root);
        cfg["upstreams"] = json!([
            {"id": "legacy", "name": "legacy", "proto": "udp",
             "host": "1.1.1.1:53", "port": 53, "enabled": true, "group": "domestic"}
        ]);
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let report = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert_eq!(report.from, 4, "来源版本必须仍是 4");
        assert!(!report.schema_migrated, "v4 不涉及 schema 版本迁移");
        assert!(report.changed, "v4 残留 host:port 属于启动期变更");
        assert_eq!(cfg["config_version"], json!(4));
        assert_eq!(cfg["upstreams"][0]["host"], json!("1.1.1.1"));
        assert_eq!(cfg["upstreams"][0]["port"], json!(53));
        assert!(
            report.steps.iter().any(|s| s.contains("归一化上游")),
            "归一步骤必须可见：{:?}",
            report.steps
        );

        backup_config_before_startup_migration(Some(&cfg_path), &report);
        let baks = startup_backups(&root);
        assert_eq!(baks.len(), 1, "v4 残留形态必须产生备份：{baks:?}");
        assert!(
            baks[0].starts_with("config.json.bak.v4-"),
            "非 schema 变更的备份名必须是 .bak.v4-<ts>：{baks:?}"
        );
        assert_eq!(
            std::fs::read(root.join(&baks[0])).unwrap(),
            bytes,
            "备份必须是归一前的原始字节"
        );

        // state 首次提交会把归一结果写盘 ⇒ 再次启动无变更、无新备份。
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let again = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert!(!again.changed, "已归一后不得再算变更：{:?}", again.steps);
        backup_config_before_startup_migration(Some(&cfg_path), &again);
        assert_eq!(startup_backups(&root).len(), 1, "无变更不得新增备份");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.3（P3-03）**：已是 v4 但缺 `api.trusted_proxies` / 缺默认顶层键 ⇒
    /// `migrate_cfg` 补齐（纳入变更检测）并生成 `.bak.v4-<ts>`；备份失败路径 fail-closed
    /// （由 `backup_config_before_startup_migration` 的 `exit(2)` 保证，无法在进程内单测）。
    #[test]
    fn p3_03_v4_missing_trusted_proxies_and_default_keys_are_backed_up() {
        let root = mig_tmp("p303-v4tp");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        cfg["api"]
            .as_object_mut()
            .unwrap()
            .remove("trusted_proxies");
        cfg.as_object_mut().unwrap().remove("neg_ttl_max");
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let report = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert!(report.changed);
        assert_eq!(report.from, 4);
        assert!(
            report.steps.iter().any(|s| s.contains("trusted_proxies")),
            "v4 缺子键必须补：{:?}",
            report.steps
        );
        assert!(
            !report.steps.iter().any(|s| s.contains("v3→v4")),
            "v4 形状归一不得再打印 v3→v4 前缀（2.3.4 / P3-03）：{:?}",
            report.steps
        );
        assert_eq!(cfg["api"]["trusted_proxies"], json!([]));
        assert_eq!(cfg["neg_ttl_max"], json!(300), "缺默认顶层键必须补齐");
        assert!(report.added_top_level >= 1, "{report:?}");

        backup_config_before_startup_migration(Some(&cfg_path), &report);
        let baks = startup_backups(&root);
        assert_eq!(baks.len(), 1, "{baks:?}");
        assert!(baks[0].starts_with("config.json.bak.v4-"), "{baks:?}");
        assert_eq!(std::fs::read(root.join(&baks[0])).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.3（P3-03）**：v3 正常迁移仍然备份为 `.bak.v3-<ts>`（2.3.2 行为不回归），
    /// 内容为迁移前原字节，迁移后 `config_version=4` 且补 `api.trusted_proxies`。
    #[test]
    fn p3_03_v3_migration_still_backs_up_with_source_version() {
        let root = mig_tmp("p303-v3");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        cfg["config_version"] = json!(3);
        cfg["api"]
            .as_object_mut()
            .unwrap()
            .remove("trusted_proxies");
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let report = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert_eq!(report.from, 3);
        assert!(report.schema_migrated);
        assert!(report.changed);
        assert_eq!(cfg["config_version"], json!(4));
        assert_eq!(cfg["api"]["trusted_proxies"], json!([]));

        backup_config_before_startup_migration(Some(&cfg_path), &report);
        let baks = startup_backups(&root);
        assert_eq!(baks.len(), 1, "{baks:?}");
        assert!(
            baks[0].starts_with("config.json.bak.v3-"),
            "schema 迁移必须用来源版本命名：{baks:?}"
        );
        assert_eq!(std::fs::read(root.join(&baks[0])).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.3（P3-03）**：无变更 ⇒ 不产生备份；同一份待迁移内容（`state_persist=false`
    /// 导致配置不落盘）重复启动 ⇒ 也不重复刷备份（内容相同即跳过）。
    #[test]
    fn p3_03_no_change_no_backup_and_repeat_startup_no_duplicate() {
        let root = mig_tmp("p303-nochange");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        // 模拟 state 首次提交后的形状：v3+ 持久化写者会删掉 `config.json.rules` 镜像键。
        cfg.as_object_mut().unwrap().remove("rules");
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();
        let report = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert!(
            !report.changed,
            "完整 v4 配置不得算变更：{:?}",
            report.steps
        );
        assert!(
            cfg.get("rules").is_none(),
            "`rules` 镜像键不得在启动补键时被补回（否则每次启动都算变更、重复备份）"
        );
        backup_config_before_startup_migration(Some(&cfg_path), &report);
        assert!(
            startup_backups(&root).is_empty(),
            "无变更不得产生任何备份：{:?}",
            startup_backups(&root)
        );

        // 写一份"带 host:port 的待迁移配置"到磁盘；模拟 state_persist=false：它不会被写回。
        let mut pending = cfg.clone();
        pending["upstreams"] = json!([
            {"id": "legacy", "proto": "udp", "host": "dns.example.com:5353", "port": 53}
        ]);
        let pending_bytes = serde_json::to_vec_pretty(&pending).unwrap();
        std::fs::write(&cfg_path, &pending_bytes).unwrap();

        let r1 = migrate_cfg(&mut pending, Some(&cfg_path));
        assert!(r1.changed);
        backup_config_before_startup_migration(Some(&cfg_path), &r1);
        assert_eq!(startup_backups(&root).len(), 1);

        // 第二次启动：配置字节未变 ⇒ 检测到同样的变更，但已有逐字节相同的备份 ⇒ 跳过。
        let mut pending2 = cfg.clone();
        pending2["upstreams"] = json!([
            {"id": "legacy", "proto": "udp", "host": "dns.example.com:5353", "port": 53}
        ]);
        let r2 = migrate_cfg(&mut pending2, Some(&cfg_path));
        assert!(r2.changed, "配置未落盘 ⇒ 第二次启动仍检测到变更");
        backup_config_before_startup_migration(Some(&cfg_path), &r2);
        assert_eq!(
            startup_backups(&root).len(),
            1,
            "同一份待迁移内容不得重复刷备份：{:?}",
            startup_backups(&root)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.4（P3-01）**：v4 + `cache_size` 越界 ⇒ 夹取**纳入 changed**、写前备份原文件；
    /// 无越界 ⇒ 不备份、不算变更（与 2.3.3 行为一致）。
    #[test]
    fn p3_01_clamp_is_part_of_changed_and_backed_up() {
        let root = mig_tmp("p301-clamp");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        cfg["cache_size"] = json!(999_999_999_u64);
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let report = migrate_cfg(&mut cfg, Some(&cfg_path));
        assert_eq!(report.from, 4);
        assert!(!report.schema_migrated, "夹取不是 schema 版本迁移");
        assert_eq!(report.clamped, 1, "越界键必须计入 clamped：{report:?}");
        assert!(report.changed, "夹取必须进入 changed 判据（否则没有备份）");
        assert_eq!(cfg["cache_size"], json!(4_194_304_u64), "必须夹到上界");

        backup_config_before_startup_migration(Some(&cfg_path), &report);
        let baks = startup_backups(&root);
        assert_eq!(baks.len(), 1, "越界夹取必须产生备份：{baks:?}");
        assert!(baks[0].starts_with("config.json.bak.v4-"), "{baks:?}");
        assert_eq!(
            std::fs::read(root.join(&baks[0])).unwrap(),
            bytes,
            "备份必须是夹取前的原始字节（可回滚）"
        );
        assert_eq!(
            std::fs::read(&cfg_path).unwrap(),
            bytes,
            "备份阶段仍不得改写磁盘（真正写盘由 state 首次提交完成）"
        );

        // 反向：无越界 ⇒ 0 备份、0 变更。
        let root2 = mig_tmp("p301-noclamp");
        let (mut cfg2, cfg2_path, _) = write_complete_v4_config(&root2);
        let clean = migrate_cfg(&mut cfg2, Some(&cfg2_path));
        assert_eq!(clean.clamped, 0, "{:?}", clean.steps);
        assert!(!clean.changed, "无越界不得算变更：{:?}", clean.steps);
        backup_config_before_startup_migration(Some(&cfg2_path), &clean);
        assert!(
            startup_backups(&root2).is_empty(),
            "无越界不得产生备份：{:?}",
            startup_backups(&root2)
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    /// **2.3.4（P3-04）**：同一秒内两份**内容不同**的启动备份不得互相覆盖
    /// （`O_EXCL` 独占创建 + 序号重试），两份内容都能回滚；相同内容仍只留一份。
    #[test]
    fn p3_04_same_second_backups_are_unique_and_rollbackable() {
        let root = mig_tmp("p304-uniq");
        std::fs::create_dir_all(&root).unwrap();
        let src = root.join("config.json");
        let base = backup_bak_base(&src, "v4");
        let ts = 1_760_000_000_u64;

        std::fs::write(&src, b"{\"generation\":1}").unwrap();
        let b1 = create_unique_startup_backup(&src, &base, ts).unwrap();
        std::fs::write(&src, b"{\"generation\":2}").unwrap();
        let b2 = create_unique_startup_backup(&src, &base, ts).unwrap();
        assert_ne!(b1, b2, "同秒两份不同内容必须落到不同文件：{b1:?} / {b2:?}");
        assert!(
            b1.to_string_lossy().ends_with(&format!("-{ts}")),
            "首份保持原命名：{b1:?}"
        );
        assert!(
            b2.to_string_lossy().ends_with(&format!("-{ts}-1")),
            "冲突份追加序号：{b2:?}"
        );
        assert_eq!(std::fs::read(&b1).unwrap(), b"{\"generation\":1}");
        assert_eq!(std::fs::read(&b2).unwrap(), b"{\"generation\":2}");
        assert_eq!(startup_backups(&root).len(), 2, "两份备份必须同时存在");

        // 相同内容：已有逐字节相同的备份 ⇒ 第二次启动不再新增（find_identical 去重）。
        let report = StartupMigration {
            from: 4,
            changed: true,
            ..Default::default()
        };
        std::fs::write(&src, b"{\"generation\":3}").unwrap();
        backup_config_before_startup_migration(Some(&src), &report);
        backup_config_before_startup_migration(Some(&src), &report);
        assert_eq!(
            startup_backups(&root).len(),
            3,
            "相同内容只留一份：{:?}",
            startup_backups(&root)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /* ===================================================================== */
    /* 2.3.5 · P3-01（启动备份权限/持久化 fail-closed）                        */
    /* ===================================================================== */

    /// 测试辅助：文件的权限位（低 9 位）。
    fn mode_of(p: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    /// 测试辅助：设置权限位。
    fn set_mode(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// 测试辅助：在临时目录里创建 FIFO（P2-05 的夹具）。
    fn make_fifo(p: &std::path::Path) {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).expect("CString");
        // SAFETY: `c` 是有效的 NUL 结尾路径；mode 只含权限位。
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo 失败: {}", std::io::Error::last_os_error());
    }

    /// 测试辅助：对目录持独占 `flock`（P3-05 并发启动）。
    fn hold_dir_lock(dir: &std::path::Path) -> std::fs::File {
        use std::os::unix::io::AsRawFd;
        let f = std::fs::File::open(dir).expect("open dir");
        // SAFETY: `f` 由调用者持有到测试结束；flock 只读 fd。
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "flock 失败: {}", std::io::Error::last_os_error());
        f
    }

    /// 测试辅助：在独立线程里跑 `f`，超时即判定"挂起"（P2-05 回归的 fail-fast 版本）。
    fn with_timeout<T, F>(secs: u64, f: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(secs)).ok()
    }

    /// **2.3.5（P3-01）**：备份必须**创建即窄权限** —— 源 0640 ⇒ 备份 0640；
    /// 源过宽（0644/0666）⇒ 备份仍不宽于 0640；含 token 的备份永远不是 world-readable。
    #[test]
    fn p3_01_backup_permissions_are_narrow_and_match_source() {
        let root = mig_tmp("p301-perm");
        let src = root.join("config.json");
        let token_json = br#"{"api":{"token":"s3cr3t-token-value"},"dns_port":5353}"#;
        std::fs::write(&src, token_json).unwrap();

        // ① 源 0640（安装脚本设定的生产值）⇒ 备份 0640。
        set_mode(&src, 0o640);
        let b1 = create_unique_startup_backup(&src, &backup_bak_base(&src, "v4"), 1_760_000_100)
            .unwrap();
        assert_eq!(mode_of(&b1), 0o640, "源 0640 ⇒ 备份 0640");
        assert_eq!(
            mode_of(&b1) & 0o007,
            0,
            "含 token 的备份不得 world-readable（2.3.4 默认 0644 的缺陷）"
        );
        assert_eq!(std::fs::read(&b1).unwrap(), token_json);

        // ② 源 0666（历史遗留的过宽权限）⇒ 备份也不得宽于 0640。
        set_mode(&src, 0o666);
        let b2 = create_unique_startup_backup(&src, &backup_bak_base(&src, "v4"), 1_760_000_101)
            .unwrap();
        assert_eq!(mode_of(&b2), 0o640, "源 0666 必须收窄到 0640");

        // ③ 源 0600 ⇒ 备份 0600（不复制组/other 位）。
        set_mode(&src, 0o600);
        let b3 = create_unique_startup_backup(&src, &backup_bak_base(&src, "v4"), 1_760_000_102)
            .unwrap();
        assert_eq!(mode_of(&b3), 0o600, "源 0600 ⇒ 备份 0600");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.5（P3-01）**：`set_permissions` 失败必须 **fail-closed** —— 返回 Err、
    /// 删除半成品备份（2.3.4 用 `let _` 忽略 ⇒ 备份可能永久 0644 且函数仍返回 Ok）。
    #[test]
    fn p3_01_set_permissions_failure_is_fail_closed() {
        let root = mig_tmp("p301-chmodfail");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);

        crate::test_hooks::set_fail_set_permissions(true);
        let r = create_unique_startup_backup(&src, &backup_bak_base(&src, "v4"), 1_760_000_200);
        crate::test_hooks::set_fail_set_permissions(false);
        let e = r.expect_err("set_permissions 失败必须返回 Err（fail-closed）");
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        assert!(
            startup_backups(&root).is_empty(),
            "失败必须删除半成品：{:?}",
            startup_backups(&root)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-01）**：目录 fsync 失败**不再 fail-closed** —— 备份仍在、只 WARN。
    /// 2.3.5 在 FUSE/NFS/只读目录上会因此拒绝启动（systemd 每 2 s 重启一次）。
    #[test]
    fn p3_01_dir_fsync_failure_is_nonfatal() {
        let root = mig_tmp("p301-dirfsync");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o600);

        crate::test_hooks::set_fail_dir_fsync(true);
        let r = create_unique_startup_backup(&src, &backup_bak_base(&src, "v4"), 1_760_000_300);
        crate::test_hooks::set_fail_dir_fsync(false);
        let bak = r.expect("目录 fsync 失败只 WARN，备份必须保留且函数返回 Ok");
        assert_eq!(mode_of(&bak), 0o600, "备份权限仍必须正确");
        assert_eq!(std::fs::read(&bak).unwrap(), br#"{"api":{"token":"tok"}}"#);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-01）**：目录 fsync 的 errno 白名单 = 22/38/95；**45 必须剔除**
    /// （Linux 上 45 是废弃的 EL2NSYNC，不是 ENOTSUP）。
    #[test]
    fn p3_01_unsupported_dir_fsync_errno_whitelist() {
        for code in [22, 38, 95] {
            assert!(
                is_unsupported_dir_fsync(&std::io::Error::from_raw_os_error(code)),
                "errno {code} 必须视为“文件系统不支持目录 fsync”"
            );
        }
        for code in [45, 13, 30, 2] {
            assert!(
                !is_unsupported_dir_fsync(&std::io::Error::from_raw_os_error(code)),
                "errno {code} 不得被误判为“不支持”（45=EL2NSYNC / 13=EACCES / 30=EROFS / 2=ENOENT）"
            );
        }
    }

    /// **2.3.5（P3-01）**：`--config config.json`（纯文件名、无目录成分）的父目录是空路径；
    /// 目录 fsync 必须按 `.` 处理，**不得**因 `File::open("")` ENOENT 而拒绝启动。
    #[test]
    fn p3_01_sync_parent_dir_handles_bare_relative_filename() {
        sync_parent_dir(Path::new("config.json"))
            .expect("纯文件名配置的父目录必须按 `.` 处理（不得 ENOENT）");
    }

    /// **2.3.6（P2-01/P2-03）**：启动时**无条件**（不看 changed/label/内容）收窄目录下
    /// **全部严格匹配的产品备份**；非产品文件（`.bak.evil`、`.bak.v4-abc`、`.bakx`、
    /// `config.json.other`）与目录一律不动。
    #[test]
    fn p2_01_all_strict_product_backups_are_hardened_without_changed() {
        let root = mig_tmp("p201-harden");
        let src = root.join("config.json");
        std::fs::write(&src, b"{\"api\":{\"token\":\"tok\"}}").unwrap();
        set_mode(&src, 0o640);
        let products = [
            ("config.json.bak.v4-1", 0o666),
            ("config.json.bak.v3-2", 0o644),
            ("config.json.bak.v4-3-1", 0o666),
            // migrate-config 的写前备份（同为产品命名、同含 token）
            ("config.json.bak.3", 0o644),
        ];
        for (name, mode) in products {
            let p = root.join(name);
            std::fs::write(&p, b"{\"old\":1}").unwrap();
            set_mode(&p, mode);
        }
        let lookalikes = [
            "config.json.bak.evil",
            "config.json.bak.v4-abc",
            "config.json.bakx",
            "config.json.other",
            // **2.3.7（P3-01）**：migrate-config 只写纯 `<ts>`；`<ts>-<seq>` 是用户自建备份，
            // 2.3.6 的 `is_timestamp_suffix` 误把它当产品备份（chmod/隔离用户文件）。
            "config.json.bak.20240101-1",
        ];
        for name in lookalikes {
            let p = root.join(name);
            std::fs::write(&p, b"{\"old\":1}").unwrap();
            set_mode(&p, 0o666);
        }
        let subdir = root.join("config.json.bak.v4-9");
        std::fs::create_dir(&subdir).unwrap();
        set_mode(&subdir, 0o777);

        let stats = harden_startup_backup_permissions(Some(&src));

        for (name, _) in products {
            assert_eq!(mode_of(&root.join(name)), 0o640, "{name} 必须收窄到 0640");
        }
        assert_eq!(stats.hardened, 4, "{stats:?}");
        assert_eq!(stats.skipped_non_regular, 1, "目录必须被跳过：{stats:?}");
        for name in lookalikes {
            assert_eq!(
                mode_of(&root.join(name)),
                0o666,
                "{name} 不是产品备份，不得改动"
            );
        }
        assert_eq!(mode_of(&subdir), 0o777, "同名目录不得 chmod");
        assert!(subdir.is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P2-01）**：同一内容的多份备份**全部**处理（2.3.5 只处理 sort 后最后一份）。
    #[test]
    fn p2_01_repeated_identical_backups_are_all_narrowed() {
        let root = mig_tmp("p201-dup");
        let src = root.join("config.json");
        let data = br#"{"api":{"token":"tok"}}"#;
        std::fs::write(&src, data).unwrap();
        set_mode(&src, 0o640);
        for ts in [100u64, 101, 102] {
            let p = root.join(format!("config.json.bak.v4-{ts}"));
            std::fs::write(&p, data).unwrap();
            set_mode(&p, 0o644);
        }
        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.hardened, 3, "{stats:?}");
        for ts in [100, 101, 102] {
            assert_eq!(
                mode_of(&root.join(format!("config.json.bak.v4-{ts}"))),
                0o640,
                "重复内容备份 {ts} 也必须收窄"
            );
        }
        let hit = find_identical_startup_backup(&src, "v4").unwrap();
        assert!(hit.is_some(), "同内容备份仍应被 find_identical 命中");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P2-05）**：FIFO 备份必须被**快速跳过**，`harden` / `find_identical` 都不得阻塞。
    #[test]
    fn p2_05_fifo_backup_is_skipped_without_blocking() {
        let root = mig_tmp("p205-fifo");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let fifo = root.join("config.json.bak.v4-1700000000");
        make_fifo(&fifo);

        let stats = with_timeout(10, {
            let src = src.clone();
            move || harden_startup_backup_permissions(Some(&src))
        })
        .expect("harden 在读 FIFO 时挂起（P2-05 回归）");
        assert_eq!(stats.skipped_non_regular, 1, "{stats:?}");
        assert!(fifo.exists(), "FIFO 不得被删除/移动");

        let hit = with_timeout(10, {
            let src = src.clone();
            move || find_identical_startup_backup(&src, "v4")
        })
        .expect("find_identical 在读 FIFO 时挂起（P2-05 回归）");
        assert!(hit.unwrap().is_none(), "FIFO 不得被当作备份内容命中");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P2-05/P3-03）**：符号链接与硬链接都必须跳过 —— 不 chmod 链接目标、
    /// 不把权限穿透到目录外的同 inode 文件。
    #[test]
    fn p2_05_symlink_and_hardlink_backups_are_skipped() {
        let root = mig_tmp("p205-link");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let outside = root.join("outside-token");
        std::fs::write(&outside, br#"{"api":{"token":"outside"}}"#).unwrap();
        set_mode(&outside, 0o644);

        std::os::unix::fs::symlink(&outside, root.join("config.json.bak.v4-1")).unwrap();
        std::fs::hard_link(&outside, root.join("config.json.bak.v4-2")).unwrap();

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.skipped_symlink, 1, "{stats:?}");
        assert_eq!(stats.skipped_hardlink, 1, "{stats:?}");
        assert_eq!(
            mode_of(&outside),
            0o644,
            "链接目标/同 inode 文件不得被 chmod"
        );
        assert_eq!(
            mode_of(&root.join("config.json.bak.v4-2")),
            0o644,
            "硬链接本身的权限也不得被改（会穿透）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P2-01）**：> 4 MiB 的旧备份也必须收窄 —— 2.3.6 按“备份大小上限”跳过
    /// chmod，导致含 token 的 0644 大备份**永久** world-readable（收窄不需要读内容）。
    #[test]
    fn p2_01_oversize_backup_is_still_narrowed() {
        let root = mig_tmp("p201-bigbak");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000000");
        let data = vec![b'x'; 5 * 1024 * 1024];
        std::fs::write(&old, &data).unwrap();
        set_mode(&old, 0o644);

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.hardened, 1, "{stats:?}");
        assert_eq!(mode_of(&old), 0o640, "5 MiB 旧备份也必须收窄到 0640");
        assert_eq!(std::fs::read(&old).unwrap(), data, "收窄不得改内容");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P1-01）**：配置 > 4 MiB 时同内容备份仍必须被去重 —— 2.3.6 把备份侧的
    /// 4 MiB 上限套在“当前配置”上，`changed=true` 的每次启动都新增一份完整备份。
    #[test]
    fn p1_01_large_config_dedupes_identical_backup() {
        let root = mig_tmp("p101-bigcfg");
        let src = root.join("config.json");
        let data = vec![b'{'; 5 * 1024 * 1024];
        std::fs::write(&src, &data).unwrap();
        set_mode(&src, 0o640);
        let bak = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&bak, &data).unwrap();
        set_mode(&bak, 0o640);

        let hit = find_identical_startup_backup(&src, "v4")
            .expect("lookup must not fail")
            .expect("5 MiB 配置的相同备份必须命中（2.3.6 的 4 MiB 上限会漏掉）");
        assert_eq!(hit, bak);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P2-03）**：当前配置是硬链接（`nlink>1`，配置管理常见）时不得失去去重 ——
    /// 2.3.6 的 `read_regular_bounded` 把 `nlink==1` 判据也套在配置上。
    #[test]
    fn p2_03_hardlinked_config_dedupes_identical_backup() {
        let root = mig_tmp("p203-hardcfg");
        let src = root.join("config.json");
        let data = br#"{"api":{"token":"tok"}}"#;
        std::fs::write(&src, data).unwrap();
        set_mode(&src, 0o640);
        std::fs::hard_link(&src, root.join("config.current")).unwrap();
        assert_eq!(std::fs::metadata(&src).unwrap().nlink(), 2);
        let bak = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&bak, data).unwrap();
        set_mode(&bak, 0o640);

        let hit = find_identical_startup_backup(&src, "v4")
            .expect("lookup must not fail")
            .expect("硬链接配置的同内容备份必须命中");
        assert_eq!(hit, bak);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P3-02）**：隔离文件/目录的权限收窄走 fd 级 fchmod，**不跟随符号链接**；
    /// 2.3.6 的 `std::fs::set_permissions(&dest)` 会改到链接目标。
    #[test]
    fn p3_02_no_follow_chmod_does_not_touch_symlink_targets() {
        let root = mig_tmp("p302-nofollow");
        let target = root.join("outside-token");
        std::fs::write(&target, b"secret").unwrap();
        set_mode(&target, 0o644);
        let link = root.join("q-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(
            set_mode_no_follow(&link, 0o600).is_err(),
            "符号链接必须被 O_NOFOLLOW 拒绝"
        );
        assert_eq!(mode_of(&target), 0o644, "链接目标权限不得被改");
        set_mode_no_follow(&target, 0o600).expect("普通文件可正常收窄");
        assert_eq!(mode_of(&target), 0o600);

        let dir = root.join("qdir");
        std::fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o755);
        set_dir_mode_no_follow(&dir, 0o700).expect("真实目录可正常收窄");
        assert_eq!(mode_of(&dir), 0o700);
        let dlink = root.join("qdir-link");
        std::os::unix::fs::symlink(&dir, &dlink).unwrap();
        assert!(
            set_dir_mode_no_follow(&dlink, 0o755).is_err(),
            "目录符号链接必须被 O_NOFOLLOW 拒绝"
        );
        assert_eq!(mode_of(&dir), 0o700, "目录链接目标权限不得被改");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P2-02）**：`renameat2` 不可用时的 `hard_link` 回退仍“不覆盖 + 内容保留”。
    #[test]
    fn p2_02_hardlink_fallback_moves_without_overwrite() {
        let root = mig_tmp("p202-fallback");
        let src = root.join("src.bin");
        let dest = root.join("dest.bin");
        std::fs::write(&src, b"new").unwrap();

        crate::test_hooks::set_force_move_fallback(true);
        let ok = move_no_replace(&src, &dest);
        crate::test_hooks::set_force_move_fallback(false);
        ok.expect("回退路径必须完成移动");
        assert!(!src.exists(), "移动后源必须消失");
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");

        let src2 = root.join("src2.bin");
        let dest2 = root.join("dest2.bin");
        std::fs::write(&src2, b"new2").unwrap();
        std::fs::write(&dest2, b"old2").unwrap();
        crate::test_hooks::set_force_move_fallback(true);
        let err = move_no_replace(&src2, &dest2);
        crate::test_hooks::set_force_move_fallback(false);
        assert_eq!(
            err.expect_err("目标已存在时必须 AlreadyExists").kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&dest2).unwrap(), b"old2", "不得覆盖");
        assert!(src2.exists(), "失败时源保持原状");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.7（P3-04）**：占位 + rename 的兼容路径若 rename 失败，必须删掉 0 字节占位，
    /// 否则隔离目录（0700）里留下永久垃圾（2.3.6 直接返回、不清占位）。
    #[test]
    fn p3_04_placeholder_is_removed_when_rename_fails() {
        let root = mig_tmp("p304-phclean");
        let src = root.join("src.bin");
        let dest = root.join("dest.bin");
        std::fs::write(&src, b"new").unwrap();

        crate::test_hooks::set_fail_placeholder_rename(true);
        let r = move_via_placeholder(&src, &dest);
        crate::test_hooks::set_fail_placeholder_rename(false);

        assert!(r.is_err(), "注入 rename 失败后必须返回 Err");
        assert!(!dest.exists(), "rename 失败必须删除 O_EXCL 占位");
        assert!(src.exists(), "失败时源文件保持原状");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P2-01）**：回退路径（`hard_link`+`unlink`）在两步之间崩溃会留下
    /// `nlink=2` 残留（原路径 + `.backup-quarantine/` 内同 inode）。2.3.6/2.3.7 把它一律
    /// 当"用户的硬链接"永久跳过 ⇒ 含 token 的 0644 备份永不收窄。现在必须**完成迁移**。
    #[test]
    fn p2_01_interrupted_fallback_move_is_repaired() {
        let root = mig_tmp("p201-repair");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000200");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        set_mode(&qdir, 0o700);
        std::fs::hard_link(
            &old,
            qdir.join("1700000000-999-config.json.bak.v4-1700000200"),
        )
        .unwrap();
        assert_eq!(std::fs::metadata(&old).unwrap().nlink(), 2);

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.repaired_moves, 1, "{stats:?}");
        assert_eq!(stats.skipped_hardlink, 0, "{stats:?}");
        assert!(!old.exists(), "被打断的 move 必须完成（原路径消失）");
        assert_eq!(
            std::fs::read_dir(&qdir).unwrap().count(),
            1,
            "隔离目录内的副本必须保留"
        );
        let qcopy = std::fs::read_dir(&qdir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            mode_of(&qcopy),
            0o600,
            "**2.3.9（P3-01）**：修复路径必须与正常隔离路径同口径，把副本收到 0600"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P2-01）**：真正的"用户硬链接"（另一条链接**不在**隔离目录里）仍必须跳过，
    /// 不能因为新增的修复逻辑把 chmod 穿透到目录外的用户文件。
    #[test]
    fn p2_01_user_hardlink_is_still_skipped() {
        let root = mig_tmp("p201-userlink");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let outside = root.join("user-copy");
        std::fs::write(&outside, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&outside, 0o644);
        let old = root.join("config.json.bak.v4-1700000210");
        std::fs::hard_link(&outside, &old).unwrap();
        assert_eq!(std::fs::metadata(&old).unwrap().nlink(), 2);

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.skipped_hardlink, 1, "{stats:?}");
        assert_eq!(stats.repaired_moves, 0, "{stats:?}");
        assert_eq!(mode_of(&outside), 0o644, "用户文件权限不得被改");
        assert!(old.exists(), "用户硬链接不得被删除");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.9（P3-01）**：P2-01 的修复路径不得**绕过** P3-03 的不变式 —— 隔离目录已不满足
    /// 0700 时，不能把唯一副本留在里面（日志会声称"目录 0700 保护"）。此时必须**不删**原
    /// 路径，改为就地收窄两个链接（它们都属于本服务），并计入 `quarantine_insecure`。
    #[test]
    fn p3_01_repair_refuses_insecure_quarantine_dir() {
        let root = mig_tmp("p301-insecure");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000250");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        // 模拟"崩溃后运维把隔离目录放宽"（或 0700 未生效）。
        set_mode(&qdir, 0o755);
        std::fs::hard_link(
            &old,
            qdir.join("1700000000-999-config.json.bak.v4-1700000250"),
        )
        .unwrap();

        // **2.4.0（P3-02）**：harden 现在会先尝试把隔离目录按 fd 收窄到 0700（与
        // `quarantine_startup_backup` 同口径）。这里用测试钩子模拟"目录 root-owned/只读，
        // 收窄失败"，才进入"不达标 ⇒ 就地收窄、不完成 move"的分支。
        crate::test_hooks::set_fail_dir_mode_no_follow(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_dir_mode_no_follow(false);
        assert_eq!(stats.quarantine_insecure, 1, "{stats:?}");
        assert_eq!(
            stats.repaired_moves, 0,
            "不达标目录不得作为唯一副本：不得完成 move"
        );
        assert!(old.exists(), "原路径必须保留（不制造“已隔离”的错觉）");
        assert_eq!(mode_of(&old), 0o640, "两个链接都必须就地收窄（同一 inode）");
        let qcopy = std::fs::read_dir(&qdir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(mode_of(&qcopy), 0o640, "隔离副本同一 inode：权限同步收窄");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.9（P3-06）**：同一目录里**多份**崩溃残留必须共用一次隔离目录扫描并全部修复
    /// （2.3.8 是每份都重新 `read_dir`；隔离目录只增不减 ⇒ O(n²)）。
    #[test]
    fn p3_06_quarantine_index_repairs_multiple_residues() {
        let root = mig_tmp("p306-qindex");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        set_mode(&qdir, 0o700);
        let mut olds = Vec::new();
        for i in 0..3u64 {
            let old = root.join(format!("config.json.bak.v4-17000003{i}"));
            std::fs::write(&old, format!(r#"{{"api":{{"token":"leak{i}"}}}}"#)).unwrap();
            set_mode(&old, 0o644);
            std::fs::hard_link(
                &old,
                qdir.join(format!("1700000000-99{i}-config.json.bak.v4-17000003{i}")),
            )
            .unwrap();
            olds.push(old);
        }
        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.repaired_moves, 3, "{stats:?}");
        assert_eq!(stats.skipped_hardlink, 0, "{stats:?}");
        for old in &olds {
            assert!(!old.exists(), "每份残留都必须完成 move：{}", old.display());
        }
        assert_eq!(std::fs::read_dir(&qdir).unwrap().count(), 3);
        let modes: Vec<u32> = std::fs::read_dir(&qdir)
            .unwrap()
            .map(|e| mode_of(&e.unwrap().path()))
            .collect();
        assert_eq!(modes, vec![0o600, 0o600, 0o600], "{modes:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-02）**：`.backup-quarantine/` 已存在（另一实例/运维预建）时必须**复用它**
    /// —— 2.3.7 及更早的 `DirBuilder::create` 会把 `EEXIST` 当致命错误，导致隔离偶发失效。
    #[test]
    fn p3_02_existing_quarantine_dir_is_reused() {
        let root = mig_tmp("p302-qreuse");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000300");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        set_mode(&qdir, 0o700);

        crate::test_hooks::set_fail_set_permissions_errno(libc::EPERM);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions_errno(0);

        assert_eq!(stats.quarantined, 1, "{stats:?}");
        assert!(!old.exists(), "已存在的隔离目录必须被复用");
        assert_eq!(std::fs::read_dir(&qdir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-02）**：`.backup-quarantine/` 在 `lstat(NotFound)` 与 `create` 之间被**另一个
    /// 实例**创建（真实竞态）⇒ `EEXIST` 不再当失败：重新校验类型后复用并完成隔离。
    #[test]
    fn p3_02_quarantine_dir_created_by_race_is_reused() {
        let root = mig_tmp("p302-qrace");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000310");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);

        crate::test_hooks::set_fail_set_permissions_errno(libc::EPERM);
        crate::test_hooks::set_race_quarantine_dir(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_race_quarantine_dir(false);
        crate::test_hooks::set_fail_set_permissions_errno(0);

        assert_eq!(stats.quarantined, 1, "{stats:?}");
        assert_eq!(stats.failed, 0, "{stats:?}");
        assert!(!old.exists(), "EEXIST 后必须复用已有隔离目录并完成 move");
        let qdir = root.join(".backup-quarantine");
        assert_eq!(std::fs::read_dir(&qdir).unwrap().count(), 1);
        assert_eq!(mode_of(&qdir), 0o700, "复用后仍强制 0700");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-03）**：隔离目录最终权限不达 0700（组/其他仍有权）时**拒绝移入** ——
    /// 移进一个非 0700 目录并不能提升保护强度，却会让日志/运维误以为"已隔离"。
    #[test]
    fn p3_03_insecure_quarantine_dir_refuses_move() {
        let root = mig_tmp("p303-qinsecure");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000400");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        set_mode(&qdir, 0o755);

        crate::test_hooks::set_fail_set_permissions_errno(libc::EPERM);
        crate::test_hooks::set_fail_dir_mode_no_follow(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_dir_mode_no_follow(false);
        crate::test_hooks::set_fail_set_permissions_errno(0);

        assert_eq!(stats.quarantine_insecure, 1, "{stats:?}");
        assert!(old.exists(), "权限不达 0700 的隔离目录不得接收文件");
        assert_eq!(std::fs::read_dir(&qdir).unwrap().count(), 0);
        assert_eq!(mode_of(&old), 0o644, "保留原状（不制造已隔离的错觉）");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-04）**：`migrate-config` 的写前备份改为独占创建 + 不跟随符号链接：
    /// 同名已存在 ⇒ 不覆盖；目标是符号链接 ⇒ 不写穿；创建即窄权限。
    #[test]
    fn p3_04_migrate_backup_is_exclusive_and_no_follow() {
        let root = mig_tmp("p304-migbak");
        let src = root.join("config.json");
        let data = br#"{"api":{"token":"tok"}}"#;
        std::fs::write(&src, data).unwrap();
        set_mode(&src, 0o644);
        let bak = root.join("config.json.bak.1700000500");
        write_migrate_config_backup(&src, &bak).expect("第一次备份必须成功");
        assert_eq!(std::fs::read(&bak).unwrap(), data);
        assert_eq!(
            mode_of(&bak),
            0o640,
            "创建即窄权限（(0644 & 0640) | 0600 = 0640）"
        );

        std::fs::write(&bak, b"keep").unwrap();
        let e = write_migrate_config_backup(&src, &bak).expect_err("同名备份不得被覆盖");
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(std::fs::read(&bak).unwrap(), b"keep");

        let target = root.join("outside");
        std::fs::write(&target, b"outside").unwrap();
        let link = root.join("config.json.bak.1700000501");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            write_migrate_config_backup(&src, &link).is_err(),
            "符号链接目标必须被拒绝"
        );
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"outside",
            "不得写穿符号链接"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.9（P3-05）**：`migrate-config` 的写前备份必须**流式**复制（2.3.8 的 `fs::read`
    /// 会把整份配置**又**读进内存一遍：peak RSS ≈ 2~3 倍文件大小，而 2.3.7 的 `fs::copy`
    /// 是流式的）。这里用 16 MiB 验证内容逐字节一致 + 权限口径不变。
    #[test]
    fn p3_05_migrate_backup_streams_large_file() {
        let root = mig_tmp("p305-stream");
        let src = root.join("config.json");
        let data: Vec<u8> = (0..16 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        set_mode(&src, 0o644);
        let bak = root.join("config.json.bak.1700000700");
        write_migrate_config_backup(&src, &bak).expect("大文件备份必须成功");
        assert_eq!(std::fs::read(&bak).unwrap(), data, "流式复制必须逐字节一致");
        assert_eq!(mode_of(&bak), 0o640);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-05）**：超长配置名的备份必须"建得出来 + 认得回来 + 仍被收窄"，
    /// 且旧的（未派生）长名备份保持兼容。
    #[test]
    fn p3_05_long_config_name_backup_is_bounded_and_recognized() {
        let root = mig_tmp("p305-longname");
        let long = format!("{}.json", "c".repeat(240));
        let src = root.join(&long);
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        assert!(long.len() > BACKUP_CFG_NAME_MAX, "测试前提：名字超过阈值");

        let base = backup_bak_base(&src, "v4");
        let created = create_unique_startup_backup(&src, &base, 1_700_000_600)
            .expect("超长名也必须能创建备份");
        let name = created.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.len() <= NAME_MAX_BYTES, "{name} len={}", name.len());
        assert!(
            is_product_startup_backup_name(OsStr::new(&long), OsStr::new(&name)),
            "识别器必须认得派生名: {name}"
        );
        let legacy = format!("{long}.bak.v4-1700000601");
        assert!(
            is_product_startup_backup_name(OsStr::new(&long), OsStr::new(&legacy)),
            "旧的未派生长名备份也必须仍被识别"
        );

        set_mode(&created, 0o666);
        let stats = harden_startup_backup_permissions(Some(&src));
        assert!(stats.hardened >= 1, "{stats:?}");
        assert_eq!(mode_of(&created), 0o640, "派生名备份也必须被收窄");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.8（P3-09）**：不变式 —— 产品**创建**的每个备份名都必须被**识别器**接受；
    /// 用户自建形态必须继续被拒绝。防止"产品写出的备份自己不认识 ⇒ 永不收窄"。
    #[test]
    fn p3_09_created_backup_names_are_always_recognized() {
        for label in ["v0", "v1", "v3", "v4", "v9", "v4294967295"] {
            for ts in [0u64, 1, 1_700_000_000, u64::MAX] {
                for attempt in [0u32, 1, 999] {
                    let name = if attempt == 0 {
                        format!("config.json.bak.{label}-{ts}")
                    } else {
                        format!("config.json.bak.{label}-{ts}-{attempt}")
                    };
                    assert!(
                        is_product_startup_backup_name(
                            OsStr::new("config.json"),
                            OsStr::new(&name)
                        ),
                        "创建的名字必须被识别: {name}"
                    );
                }
            }
        }
        for bad in [
            "config.json.bak.20240101-1",
            "config.json.bak.v4-abc",
            "config.json.bak.evil",
            "config.json.bakx",
            "config.json.other",
        ] {
            assert!(
                !is_product_startup_backup_name(OsStr::new("config.json"), OsStr::new(bad)),
                "不得识别用户形态: {bad}"
            );
        }
    }

    /// **2.4.2（P2-01）**：非 UTF-8 配置名**必须参与**旧备份权限清理（2.3.8–2.4.1 整条跳过）。
    #[test]
    fn p2_01_non_utf8_config_name_is_hardened() {
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::OsStr::from_bytes(b"/tmp/conf-\xff.json");
        let fname = std::ffi::OsStr::from_bytes(b"conf-\xff.json");
        let p = std::path::Path::new(raw);
        let mut targets: Vec<(PathBuf, OsString)> = Vec::new();
        add_harden_target(&mut targets, p);
        assert_eq!(targets.len(), 1, "非 UTF-8 名必须成为清理目标");
        assert_eq!(targets[0].1.as_os_str(), fname, "名字必须按原始字节保存");
        // 直接验证识别器（不落盘）：产品形态必须识别，用户形态继续拒绝。
        let product = std::ffi::OsStr::from_bytes(b"conf-\xff.json.bak.v4-1700000000");
        assert!(
            is_product_startup_backup_name(fname, product),
            "非 UTF-8 名的产品备份必须被识别"
        );
        let derived = std::ffi::OsStr::from_bytes(b"conf-\xff.json.bak.v4-1700000000-1");
        assert!(is_product_startup_backup_name(fname, derived), "带序号形态");
        let evil = std::ffi::OsStr::from_bytes(b"conf-\xff.json.bak.evil");
        assert!(
            !is_product_startup_backup_name(fname, evil),
            "用户形态仍不得识别"
        );
    }

    /// **2.4.2（P2-01）**：非 UTF-8 配置名也必须**去重**（2.4.1 返回 `None` ⇒ 每次启动多一份）。
    #[test]
    fn p2_01_non_utf8_config_name_dedup() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = mig_tmp("p201-dedup");
        std::fs::create_dir_all(&root).unwrap();
        let name = std::ffi::OsString::from_vec(b"c\xff.json".to_vec());
        let src = root.join(&name);
        let body = br#"{"api":{"token":"tok"}}"#;
        std::fs::write(&src, body).unwrap();
        set_mode(&src, 0o640);
        // 先造一份与当前内容逐字节相同的旧备份（派生名 = 原名，名字短）。
        let bak = root.join(std::ffi::OsStr::from_bytes(b"c\xff.json.bak.v4-1700000000"));
        std::fs::write(&bak, body).unwrap();
        set_mode(&bak, 0o640);
        let hit = find_identical_startup_backup(&src, "v4").unwrap();
        assert!(hit.is_some(), "非 UTF-8 名必须能命中逐字节相同的备份");
        assert_eq!(hit.unwrap().file_name().unwrap(), bak.file_name().unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.4.3（P3-03）**：非 UTF-8 备份名 + chmod EPERM（root-owned）⇒ **必须隔离**。
    ///
    /// 2.4.2 在 `quarantine_startup_backup` 里对文件名 `to_str()`，非 UTF-8 时直接返回
    /// `InvalidInput`（"旧备份路径没有合法文件名"）⇒ 隔离失败 ⇒ root-owned 的宽权限备份
    /// （可能含 api.token）**原地保持 world-readable**，既不收窄也不隔离。
    #[test]
    fn p3_03_non_utf8_backup_name_is_quarantined_on_eperm() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = mig_tmp("p303-qutf8");
        let name = std::ffi::OsString::from_vec(b"c\xff.json".to_vec());
        let src = root.join(&name);
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join(std::ffi::OsStr::from_bytes(b"c\xff.json.bak.v4-1700000600"));
        let content = b"{\"api\":{\"token\":\"leak\"}}";
        std::fs::write(&old, content).unwrap();
        set_mode(&old, 0o644);

        // chmod 一律 EPERM（模拟 root-owned：服务用户没有 CAP_FOWNER）⇒ 只能走隔离。
        crate::test_hooks::set_fail_set_permissions(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions(false);

        assert_eq!(stats.quarantined, 1, "{stats:?}");
        assert_eq!(stats.failed, 0, "{stats:?}");
        assert!(
            !old.exists(),
            "非 UTF-8 名的宽备份必须离开原路径（不得原地保留）"
        );
        let qdir = root.join(".backup-quarantine");
        assert_eq!(mode_of(&qdir), 0o700, "隔离目录必须 0700");
        let entries: Vec<_> = std::fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(std::fs::read(&entries[0]).unwrap(), content);
        assert_eq!(mode_of(&entries[0]), 0o600, "隔离文件必须 0600");
        let qname = entries[0].file_name().unwrap();
        let qb = qname.as_bytes();
        assert!(
            qb.contains(&0xff),
            "隔离副本名必须保留原始 0xff 字节：{qname:?}"
        );
        assert!(
            qb.ends_with(b"c\xff.json.bak.v4-1700000600"),
            "隔离副本名必须以原文件名（原始字节）结尾：{qname:?}"
        );
        let prefix_len = qb.len() - b"c\xff.json.bak.v4-1700000600".len();
        let prefix = std::str::from_utf8(&qb[..prefix_len]).unwrap();
        assert!(
            prefix.ends_with('-') && prefix.matches('-').count() == 2,
            "前缀必须是 {{ts}}-{{pid}}-：{prefix:?}"
        );
        assert!(
            prefix.bytes().all(|c| c.is_ascii_digit() || c == b'-'),
            "{prefix:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.4.3（P3-03）**：隔离副本名派生 —— UTF-8 名与 2.4.2 逐字节一致；非 UTF-8 名保留
    /// 原始字节并按 `NAME_MAX` 预算截断（不产生 U+FFFD、不超上限）。
    #[test]
    fn p3_03_quarantine_name_os_keeps_raw_bytes() {
        use std::os::unix::ffi::OsStrExt;
        // UTF-8：与旧的 &str 口径逐字节一致（含长名截断 + FNV 哈希）。
        let long_utf8 = "x".repeat(400);
        for s in ["config.json.bak.v4-1700000000".to_string(), long_utf8] {
            assert_eq!(
                quarantine_file_name_os(OsStr::new(&s)),
                OsString::from(quarantine_file_name(&s)),
                "UTF-8 名必须与 2.4.2 的派生逐字节一致：{s}"
            );
        }
        // 非 UTF-8 短名：原样保留（含 0xff）。
        let short = std::ffi::OsStr::from_bytes(b"c\xff.json.bak.v4-1700000000");
        assert_eq!(quarantine_file_name_os(short), short.to_os_string());
        // 非 UTF-8 长名：截断到 <=160 B + `-` + 16 hex，前缀原始字节不变。
        let mut long = b"L".repeat(300);
        long[10] = 0xff;
        let got = quarantine_file_name_os(std::ffi::OsStr::from_bytes(&long));
        let gb = got.as_bytes();
        assert!(
            gb.len() <= QUARANTINE_NAME_MAX,
            "派生名必须 <= {QUARANTINE_NAME_MAX} B：{}",
            gb.len()
        );
        assert_eq!(gb[10], 0xff, "原始字节不得被替换成 U+FFFD");
        let tail = &gb[QUARANTINE_NAME_CUT..];
        assert_eq!(tail.len(), 17, "截断点之后是 `-` + 16 hex：{tail:?}");
        assert_eq!(tail[0], b'-');
        assert!(tail[1..].iter().all(|c| c.is_ascii_hexdigit()), "{tail:?}");
        assert_eq!(&gb[..QUARANTINE_NAME_CUT], &long[..QUARANTINE_NAME_CUT]);
    }

    /// **2.3.6（P2-04）**：root-owned（chmod EPERM）+ 隔离目录创建失败 ⇒
    /// **不得** exit/panic；保留原状、计数 + WARN，服务继续启动。
    #[test]
    fn p2_04_quarantine_failure_is_not_fatal() {
        let root = mig_tmp("p204-qfail");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);

        crate::test_hooks::set_fail_set_permissions(true);
        crate::test_hooks::set_fail_quarantine(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_quarantine(false);
        crate::test_hooks::set_fail_set_permissions(false);

        assert_eq!(stats.quarantined, 0, "{stats:?}");
        assert_eq!(stats.failed, 1, "{stats:?}");
        assert!(old.exists(), "隔离失败时必须保留原状（内容不丢）");
        assert_eq!(mode_of(&old), 0o644);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P2-04/P3-07）**：EPERM ⇒ 移入 0700 隔离目录；隔离文件本身 0600。
    #[test]
    fn p2_04_eprem_backup_is_quarantined_with_0600() {
        let root = mig_tmp("p204-q0600");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000000");
        let content = b"{\"old\":1,\"api\":{\"token\":\"leak\"}}";
        std::fs::write(&old, content).unwrap();
        set_mode(&old, 0o644);

        crate::test_hooks::set_fail_set_permissions(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions(false);
        assert_eq!(stats.quarantined, 1, "{stats:?}");

        assert!(!old.exists(), "过宽旧备份必须离开原路径");
        let qdir = root.join(".backup-quarantine");
        assert_eq!(mode_of(&qdir), 0o700, "隔离目录必须 0700");
        let entries: Vec<_> = std::fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(std::fs::read(&entries[0]).unwrap(), content);
        assert_eq!(mode_of(&entries[0]), 0o600, "隔离文件必须 0600");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-02）**：`move_no_replace` 对已存在目标必须返回 `AlreadyExists`，**绝不覆盖**。
    #[test]
    fn p3_02_move_no_replace_refuses_to_overwrite() {
        let root = mig_tmp("p302-noreplace");
        let src = root.join("src.bin");
        let dest = root.join("dest.bin");
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dest, b"old").unwrap();
        let e = move_no_replace(&src, &dest).expect_err("目标已存在时必须失败，不得覆盖");
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            b"old",
            "既有目标内容不得被覆盖"
        );
        assert_eq!(std::fs::read(&src).unwrap(), b"new", "失败时源文件保持原状");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-02）**：同秒/同 PID 的两份隔离文件都保留（内容不同，互不覆盖）。
    #[test]
    fn p3_02_quarantine_keeps_all_same_second_files() {
        let root = mig_tmp("p302-samesec");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let a = root.join("config.json.bak.v4-1700000001");
        let b = root.join("config.json.bak.v4-1700000002");
        std::fs::write(&a, b"{\"which\":\"a\"}").unwrap();
        std::fs::write(&b, b"{\"which\":\"b\"}").unwrap();
        set_mode(&a, 0o644);
        set_mode(&b, 0o644);

        crate::test_hooks::set_fail_set_permissions(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions(false);
        assert_eq!(stats.quarantined, 2, "{stats:?}");

        let qdir = root.join(".backup-quarantine");
        let mut bodies: Vec<Vec<u8>> = std::fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| std::fs::read(e.path()).unwrap())
            .collect();
        bodies.sort();
        assert_eq!(
            bodies,
            vec![b"{\"which\":\"a\"}".to_vec(), b"{\"which\":\"b\"}".to_vec()],
            "两份隔离内容都必须保留（rename 覆盖是 2.3.5 的 P3-02）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-02）**：超长备份名隔离时截断+哈希，不得 `ENAMETOOLONG` 导致启动失败。
    #[test]
    fn p3_02_long_backup_name_is_quarantined_within_name_max() {
        let root = mig_tmp("p302-longname");
        let cfg_name = format!("{}.json", "c".repeat(228));
        assert!(cfg_name.len() > 200, "夹具必须是长文件名");
        let src = root.join(&cfg_name);
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join(format!("{cfg_name}.bak.v4-1700000000"));
        std::fs::write(&old, b"{\"old\":1}").unwrap();
        set_mode(&old, 0o644);

        crate::test_hooks::set_fail_set_permissions(true);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions(false);
        assert_eq!(stats.quarantined, 1, "{stats:?}");
        assert_eq!(stats.failed, 0, "{stats:?}");

        let qdir = root.join(".backup-quarantine");
        let entries: Vec<_> = std::fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            entries[0].len() <= 255,
            "隔离文件名 {} 超过 NAME_MAX",
            entries[0].len()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-05）**：另一实例持锁时本实例跳过（不阻塞、不改文件）；释放后下次启动处理。
    #[test]
    fn p3_05_concurrent_hardening_is_serialized() {
        let root = mig_tmp("p305-lock");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&old, b"{\"old\":1}").unwrap();
        set_mode(&old, 0o644);

        let guard = hold_dir_lock(&root);
        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.busy, 1, "{stats:?}");
        assert_eq!(mode_of(&old), 0o644, "持锁期间不得改动");
        drop(guard);

        let stats2 = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats2.hardened, 1, "{stats2:?}");
        assert_eq!(mode_of(&old), 0o640);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-06）**：配置文件缺失/不是普通文件时仍扫描父目录（备份同样含 token）。
    #[test]
    fn p3_06_missing_config_still_scans_parent() {
        let root = mig_tmp("p306-nocfg");
        let src = root.join("config.json");
        let old = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&old, b"{\"old\":1}").unwrap();
        set_mode(&old, 0o644);
        assert!(!src.exists());

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.hardened, 1, "{stats:?}");
        assert_eq!(mode_of(&old), 0o640, "配置缺失时仍必须按 0640 收窄");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.6（P3-09）**：只读文件系统（EROFS）上 chmod 失败 ⇒ 跳过 + 计数，不 exit。
    #[test]
    fn p3_09_erofs_backup_is_skipped_not_fatal() {
        let root = mig_tmp("p309-erofs");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000000");
        std::fs::write(&old, b"{\"old\":1}").unwrap();
        set_mode(&old, 0o644);

        crate::test_hooks::set_fail_set_permissions_errno(libc::EROFS);
        let stats = harden_startup_backup_permissions(Some(&src));
        crate::test_hooks::set_fail_set_permissions_errno(0);
        assert_eq!(stats.failed, 1, "{stats:?}");
        assert_eq!(stats.quarantined, 0, "EROFS 下不应尝试隔离（写不进去）");
        assert!(old.exists(), "只读 FS 上不得删/移文件");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.5（P3-01）/ 2.3.6（P3-01）**：`find_identical` 命中过宽备份时收窄；
    /// 收窄失败**不再 fail-closed**（hardening 已尝试；这里失败只 WARN 并返回命中）。
    #[test]
    fn p3_01_identical_backup_wider_than_source_is_narrowed() {
        let root = mig_tmp("p301-idthin");
        let src = root.join("config.json");
        let data = br#"{"api":{"token":"tok"}}"#;
        std::fs::write(&src, data).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1760000000");
        std::fs::write(&old, data).unwrap();
        set_mode(&old, 0o644);

        let hit = find_identical_startup_backup(&src, "v4")
            .expect("lookup must not fail")
            .expect("must hit identical backup");
        assert_eq!(hit, old);
        assert_eq!(mode_of(&old), 0o640, "过宽备份必须收窄到 0640");

        // 源更窄（0600）时，备份的组只读位也必须收掉（不宽于源）。
        set_mode(&src, 0o600);
        set_mode(&old, 0o640);
        let hit2 = find_identical_startup_backup(&src, "v4")
            .unwrap()
            .expect("must hit");
        assert_eq!(hit2, old);
        assert_eq!(mode_of(&old), 0o600, "备份不得宽于源文件");

        // 收窄失败只 WARN：仍然返回命中（不再 Err/exit）。
        set_mode(&old, 0o644);
        crate::test_hooks::set_fail_set_permissions(true);
        let r = find_identical_startup_backup(&src, "v4");
        crate::test_hooks::set_fail_set_permissions(false);
        assert!(
            r.expect("收窄失败不得让查找失败").is_some(),
            "仍应返回命中的备份路径"
        );
        assert_eq!(mode_of(&old), 0o644, "失败时保留原状");
        let _ = std::fs::remove_dir_all(&root);
    }

    /* ===================================================================== */
    /* 2.3.5 · P3-02（CLI 端口覆盖必须比较值+类型）                            */
    /* ===================================================================== */

    /// **2.3.5（P3-02）**：配置端口是**字符串** `"8353"` + `--api-port 8353` ⇒
    /// 值虽相同但 JSON 类型被归一，仍必须算 changed（生成备份 + 可归因步骤）。
    #[test]
    fn p3_02_string_port_normalization_is_changed_and_backed_up() {
        let root = mig_tmp("p302-string");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        cfg["api"]["port"] = json!("8353");
        cfg["dns_port"] = json!("5353");
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let args = Args::parse_from(["ebpdns", "--api-port", "8353", "--dns-udp-port", "5353"]);
        let steps = apply_cli_overrides(&mut cfg, &args);
        assert_eq!(
            steps.len(),
            2,
            "字符串→数字（值相同、类型不同）必须计为 changed：{steps:?}"
        );
        assert!(
            steps.iter().any(|s| s.contains("api.port")),
            "步骤必须可归因：{steps:?}"
        );
        assert!(steps.iter().any(|s| s.contains("dns_port")), "{steps:?}");
        assert_eq!(cfg["api"]["port"], json!(8353));
        assert_eq!(cfg["dns_port"], json!(5353));

        // 并入启动变更报告 ⇒ 必须生成备份（备份 = 类型归一前的原始字节）。
        let mut report = StartupMigration {
            from: 4,
            ..Default::default()
        };
        merge_cli_overrides(&mut report, steps);
        assert!(report.changed);
        assert_eq!(report.cli_overrides, 2);
        backup_config_before_startup_migration(Some(&cfg_path), &report);
        let baks = startup_backups(&root);
        assert_eq!(baks.len(), 1, "类型归一必须备份：{baks:?}");
        assert_eq!(std::fs::read(root.join(&baks[0])).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.5（P3-02）**：配置端口是**数字**且与 CLI 相同（值+类型都相同）⇒
    /// 不算 changed、不写盘、不产生备份（2.3.4 的"带同样参数重启不重复备份"保持）。
    #[test]
    fn p3_02_same_value_and_type_is_not_changed_and_not_backed_up() {
        let root = mig_tmp("p302-num");
        let (mut cfg, cfg_path, _) = write_complete_v4_config(&root);
        cfg["api"]["port"] = json!(8353);
        cfg["dns_port"] = json!(5353);
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &bytes).unwrap();

        let args = Args::parse_from(["ebpdns", "--api-port", "8353", "--dns-udp-port", "5353"]);
        let steps = apply_cli_overrides(&mut cfg, &args);
        assert!(steps.is_empty(), "值+类型都相同不得算 changed：{steps:?}");
        assert_eq!(
            std::fs::read(&cfg_path).unwrap(),
            bytes,
            "无变化不得改写磁盘"
        );

        let mut report = StartupMigration {
            from: 4,
            ..Default::default()
        };
        merge_cli_overrides(&mut report, steps);
        assert!(!report.changed);
        backup_config_before_startup_migration(Some(&cfg_path), &report);
        assert!(
            startup_backups(&root).is_empty(),
            "无变化不得产生备份：{:?}",
            startup_backups(&root)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.0（P3-04/P3-06）**：`check-config` 对连接层会拒绝的上游逐条 WARN；
    /// 显式 false 单独提示「连接层将拒绝」；`offline` 只追加一行说明（不解析主机名）。
    #[test]
    fn check_config_warns_on_connection_rejected_upstreams() {
        let cfg = json!({"upstreams": [
            {"id": "local", "proto": "udp", "host": "127.0.0.1", "port": 53},
            {"id": "deny", "proto": "udp", "host": "192.168.1.1", "port": 53, "allow_private_ip": false},
            {"id": "pub", "proto": "udp", "host": "8.8.8.8", "port": 53}
        ]});
        let w = check_config_connection_warns(&cfg, true);
        assert!(
            w.iter()
                .any(|x| x.contains("local") && x.contains("连接层会拒绝")),
            "{w:?}"
        );
        assert!(
            w.iter()
                .any(|x| x.contains("deny") && x.contains("显式") && x.contains("连接层将拒绝")),
            "显式 false 必须说明连接层将拒绝：{w:?}"
        );
        assert!(
            w.iter().any(|x| x.contains("--offline")),
            "offline 必须有一行说明：{w:?}"
        );
        // 全部公网 / disabled ⇒ 除 offline 说明外无告警（不制造噪声）。
        let clean = json!({"upstreams": [
            {"id": "pub", "proto": "udp", "host": "8.8.8.8", "port": 53},
            {"id": "off", "proto": "udp", "host": "10.0.0.1", "port": 53, "enabled": false}
        ]});
        let w2 = check_config_connection_warns(&clean, true);
        assert_eq!(w2.len(), 1, "只允许 offline 说明：{w2:?}");
    }

    /// **2.3.0（P3-03）/ 2.3.1（P2-01/P3-03）**：`nat64_prefixes` 配置键必须**先**下发到
    /// 连接层判据、**再**做兼容扫描 —— 自定义前缀内的私网内嵌字面量必须进入 overlay 并
    /// 产生 WARN；未下发前缀（2.3.0 的旧顺序）则不会命中（P2-01 的根因回归）。
    #[test]
    fn nat64_prefixes_config_reaches_connection_layer() {
        assert!(ebpdns_upstream::validate_nat64_prefixes(&["2a00:64::/96".to_string()]).is_ok());
        // ---- P2-01 回归：启动顺序 = 先 apply_nat64_prefixes，再 scan ----
        let n64_cfg = json!({
            "nat64_prefixes": ["2a00:64::/96"],
            "upstreams": [
                {"id": "n64", "proto": "udp", "host": "2a00:64::a00:1", "port": 53}
            ]
        });
        apply_nat64_prefixes(&n64_cfg).unwrap();
        let hits = scan_upstream_connection_compat(&n64_cfg, Duration::from_millis(0), false);
        assert!(
            hits.iter()
                .any(|h| matches!(h.kind, UpstreamCompatKind::PrivateLiteralMissingKey)),
            "自定义前缀内的私网内嵌字面量必须命中：{hits:?}"
        );
        let overlay = build_compat_overlay(&hits);
        let mut rc = cfg_to_resolver(&n64_cfg);
        assert_eq!(
            overlay.apply(&mut rc, &n64_cfg),
            1,
            "P2-01：必须进入内存 overlay（否则连接层拒绝 ⇒ SERVFAIL）"
        );
        assert!(rc.upstreams[0].allow_private_ip);
        let warns = check_config_connection_warns(&n64_cfg, true);
        assert!(
            warns
                .iter()
                .any(|w| w.contains("n64") && w.contains("仅内存")),
            "check-config 必须与启动同结论：{warns:?}"
        );
        // 反证：不先下发前缀（2.3.0 的顺序）⇒ 该字面量被当公网，扫描无命中。
        apply_nat64_prefixes(&json!({})).unwrap();
        let stale = scan_upstream_connection_compat(&n64_cfg, Duration::from_millis(0), false);
        assert!(
            stale.is_empty(),
            "未下发前缀时不得命中（这正是 2.3.0 漏判的路径）：{stale:?}"
        );
        // ---- P3-03：/96 内嵌 v4 判据 + 默认恢复 ----
        apply_nat64_prefixes(&json!({"nat64_prefixes": ["2a00:64::/96"]})).unwrap();
        assert!(ebpdns_upstream::is_non_global_ip(
            "2a00:64::a00:1".parse().unwrap()
        ));
        assert!(!ebpdns_upstream::is_non_global_ip(
            "2a00:64::808:808".parse().unwrap()
        ));
        // 缺键 = 默认 WKP；恢复默认，避免影响同进程其它用例。
        apply_nat64_prefixes(&json!({})).unwrap();
        assert!(!ebpdns_upstream::is_non_global_ip(
            "2a00:64::a00:1".parse().unwrap()
        ));
    }

    /// `endpoints` 快照必须**如实**列出 `udp` / `udp6` / `tcp` / `tcp6` 四项。
    #[test]
    fn endpoints_snapshot_lists_four_slots() {
        let dual: Vec<SocketAddr> = vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()];
        let eps = endpoints_of(&dual, &dual);
        assert_eq!(
            eps,
            vec![
                ("udp".to_string(), "0.0.0.0:53".to_string()),
                ("udp6".to_string(), "[::]:53".to_string()),
                ("tcp".to_string(), "0.0.0.0:53".to_string()),
                ("tcp6".to_string(), "[::]:53".to_string()),
            ],
            "四项顺序固定：udp/udp6/tcp/tcp6"
        );
        assert_eq!(endpoint_of(&eps, "udp6"), "[::]:53");
        assert_eq!(endpoint_of(&eps, "tcp6"), "[::]:53");
        // 降级（仅 IPv4，v6 绑定失败）时**不伪造** v6 条目：快照只剩两项。
        let only4: Vec<SocketAddr> = vec!["0.0.0.0:53".parse().unwrap()];
        let eps4 = endpoints_of(&only4, &only4);
        assert_eq!(eps4.len(), 2);
        assert_eq!(endpoint_of(&eps4, "udp6"), "-");
        assert_eq!(endpoint_of(&eps4, "tcp6"), "-");
    }

    /// 同一地址在 `udp` 与 `udp6` 两处重复出现 → 只绑一次（否则 `EADDRINUSE`）。
    #[test]
    fn dedupe_addrs_keeps_first_occurrence() {
        let any6: SocketAddr = "[::]:53".parse().unwrap();
        let any4: SocketAddr = "0.0.0.0:53".parse().unwrap();
        assert_eq!(dedupe_addrs(&[Some(any6), Some(any6)]), vec![any6]);
        assert_eq!(dedupe_addrs(&[Some(any4), Some(any6)]), vec![any4, any6]);
        assert_eq!(dedupe_addrs(&[Some(any4), None]), vec![any4]);
        assert!(dedupe_addrs(&[None, None]).is_empty());
    }

    /// 默认配置：`listen` 段必须回显四项（控制台可见，且 `udp6/tcp6` 默认 `[::]`）。
    #[test]
    fn default_config_exposes_dual_stack_listen() {
        let l = default_config().get("listen").cloned().unwrap_or_default();
        // 双栈必须**显式**给出四项（v2.1.6 预配置契约）：`udp6/tcp6` 允许
        // "[::]"（端口跟随 IPv4）与 "[::]:53"（内嵌端口）两种等价写法。
        for k in ["udp", "tcp", "udp6", "tcp6"] {
            assert!(
                l.get(k).and_then(Value::as_str).is_some(),
                "listen.{k} 必须存在"
            );
        }
        for k in ["udp6", "tcp6"] {
            let (host, _p) = parse_listen_cfg(l.get(k).and_then(Value::as_str));
            assert_eq!(host, "::", "listen.{k} 必须是 v6 通配");
        }
    }

    /* ============ **2.1.22 阶段一（验收 ③）**：schema 2 → 3 迁移的前进/回退 **============ */

    /* ---------- **2.1.24 / P1-3d**：`migrate-config` 的 `state_dir` 语义 ---------- */
    //
    // 2.1.23 交付报告 ⑫(3) 登记的三条缺陷（P1，不阻塞交付但**已实测污染生产**）：
    //   ① `migrate-config` **不接受** `--state-dir`（`error: unexpected argument`，rc=2）
    //      ⇒ 离线迁移没有任何"指定状态目录"的手段；
    //   ② 没有 `state_dir` 的 2.1.22-era 配置会被"只做加法"补成**生产默认路径**
    //      并**真的去读写** `/var/lib/ebpdns/state`（把测试规则写进生产真源）；
    //   ③ `reanchor` 撞上运行中实例的 `flock` 时报 **rc=1**（与"IO/备份失败"同码），
    //      而事实上"配置**已写回**、提交点未更新"，`install.sh --migrate-config`
    //      因此对这种（常规）场景**必失败**且原因被误判。

    /// ① 决策函数：**绝不回落到生产默认路径**（三种显式来源 + 优先级 + 空白串不算来源）。
    #[test]
    fn migrate_state_dir_never_falls_back_to_the_production_default() {
        // 没有任何来源 ⇒ `None`（调用方据此只做只读报告，rc=3）。
        assert_eq!(
            migrate_state_dir(&json!({}), None, None),
            None,
            "没有任何显式来源时必须返回 None —— 这就是 2.1.23 事故的判据"
        );
        // 空白串不算来源（与 `resolve_state_dir_checked` 的 trim 口径一致）。
        assert_eq!(
            migrate_state_dir(&json!({"state_dir": "   "}), None, None),
            None
        );
        assert_eq!(migrate_state_dir(&json!({}), None, Some("  ")), None);
        // 配置里有 ⇒ `Config`。
        let (p, src) = migrate_state_dir(&json!({"state_dir": "/srv/a"}), None, None).unwrap();
        assert_eq!(
            (p.to_str().unwrap(), src),
            ("/srv/a", MigrateStateDirSource::Config)
        );
        // `--state-dir` 优先于配置。
        let (p, src) = migrate_state_dir(
            &json!({"state_dir": "/srv/a"}),
            Some(std::path::Path::new("/srv/b")),
            None,
        )
        .unwrap();
        assert_eq!(
            (p.to_str().unwrap(), src),
            ("/srv/b", MigrateStateDirSource::Cli)
        );
        // 配置文件里没有 ⇒ 环境变量（仍是**显式**来源，不是默认值）。
        let (p, src) = migrate_state_dir(&json!({}), None, Some("/srv/c")).unwrap();
        assert_eq!(
            (p.to_str().unwrap(), src),
            ("/srv/c", MigrateStateDirSource::Env)
        );
    }

    /// ② **无 `--state-dir` 且配置里无 `state_dir` ⇒ 只读报告**（rc=3）：一个字节都不写。
    ///
    /// 2.1.23 在这里会：补 `state_dir=/var/lib/ebpdns/state` → 加法导入规则 →
    /// 重锚（撞锁）→ 报 `rc=1`，而配置**已经被改写**。
    #[test]
    fn migrate_config_without_state_dir_never_writes_anything() {
        let root = mig_tmp("nostate");
        let cfg_path = root.join("config.json");
        let before = serde_json::to_vec_pretty(&json!({
            "config_version": 2,
            "rules": [{"id": "r1", "match": "n1.example", "action": "block"}],
        }))
        .unwrap();
        std::fs::write(&cfg_path, &before).unwrap();
        let rc = run_migrate_config(Some(&cfg_path), false, false, false, false, None, None);
        assert_eq!(
            rc, MIGRATE_RC_NO_STATE_DIR,
            "必须返回专用退出码 3（不是 1/2/0）：既没落盘也没 IO 失败"
        );
        assert_eq!(
            std::fs::read(&cfg_path).unwrap(),
            before,
            "只读报告**不得**改写配置（逐字节比较）"
        );
        let mut names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["config.json".to_string()],
            "不得产生 .bak / .tmp / 任何 state 目录：{names:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// ③ **显式 `--state-dir` ⇒ 只写该目录**，且写回的配置里 `state_dir` = 该目录
    /// （**不得**把生产默认路径写进配置）。2.1.23 拒绝这个参数（rc=2）。
    #[test]
    fn migrate_config_with_explicit_state_dir_writes_only_that_dir() {
        let root = mig_tmp("cli");
        let state_dir = root.join("state-cli");
        let cfg_path = root.join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "config_version": 2,
                "rules": [{"id": "r9", "match": "cli.example", "action": "block"}],
            }))
            .unwrap(),
        )
        .unwrap();
        let rc = run_migrate_config(
            Some(&cfg_path),
            false,
            false,
            false,
            false,
            Some(state_dir.as_path()),
            None,
        );
        assert_eq!(rc, MIGRATE_RC_OK, "显式给目录时必须成功（rc=0）");
        let src = state_dir.join("rules.json");
        let v: Value =
            serde_json::from_slice(&std::fs::read(&src).expect("真源必须写在 `--state-dir` 里"))
                .unwrap();
        assert_eq!(v["count"], json!(1), "加法导入必须落到显式目录");
        let after: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            after["state_dir"],
            json!(state_dir.display().to_string()),
            "补进去的 `state_dir` 必须是**本次真正使用**的目录，不是生产默认路径"
        );
        assert_eq!(after["config_version"], json!(4));
        assert!(after.get("rules").is_none(), "镜像键必须删除（真源已建立）");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.9（P2-01）**：`migrate-config` 对**超长配置名**也必须能备份/写回 —— 2.3.8 的
    /// P3-05 只修了启动备份路径，`{config}.bak.<ts>` 与 `{config}.tmp.<pid>` 仍会
    /// `ENAMETOOLONG`；而启动备份失败时给出的恢复指引正是"改用 `migrate-config`"。
    #[test]
    fn p2_01_migrate_config_long_name_is_bounded() {
        let root = mig_tmp("p201-miglong");
        let state_dir = root.join("state-long");
        let cfg_name = format!("{}.json", "m".repeat(240)); // 245 B
        let cfg_path = root.join(&cfg_name);
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "config_version": 2,
                "rules": [{"id": "rl", "match": "long.example", "action": "block"}],
            }))
            .unwrap(),
        )
        .unwrap();
        let rc = run_migrate_config(
            Some(&cfg_path),
            false,
            false,
            false,
            false,
            Some(state_dir.as_path()),
            None,
        );
        assert_eq!(rc, MIGRATE_RC_OK, "长名配置也必须能完成迁移（rc={rc}）");
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            names.iter().all(|n| n.len() <= NAME_MAX_BYTES),
            "目录内文件名必须 ≤ NAME_MAX：{names:?}"
        );
        let bak = names
            .iter()
            .find(|n| n.contains(".bak."))
            .expect("必须留下写前备份");
        assert!(
            is_product_startup_backup_name(OsStr::new(&cfg_name), OsStr::new(bak)),
            "migrate-config 的备份名必须被下一次启动的 harden 识别：{bak}"
        );
        assert!(
            !names.iter().any(|n| n.contains(".tmp.")),
            "临时文件不得残留：{names:?}"
        );
        assert!(
            state_dir.join("rules.json").is_file(),
            "规则真源必须落到显式 state_dir"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// ④ 配置里**有** `state_dir` ⇒ 用它（不需要 `--state-dir`），且配置里的值**原样不动**。
    #[test]
    fn migrate_config_uses_state_dir_from_the_config_file() {
        let root = mig_tmp("cfgdir");
        let state_dir = root.join("state-cfg");
        let cfg_path = root.join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "config_version": 2,
                "state_dir": state_dir.display().to_string(),
                "rules": [{"id": "r2", "match": "cfg.example", "action": "block"}],
            }))
            .unwrap(),
        )
        .unwrap();
        let rc = run_migrate_config(Some(&cfg_path), false, false, false, false, None, None);
        assert_eq!(rc, MIGRATE_RC_OK);
        let v: Value = serde_json::from_slice(
            &std::fs::read(state_dir.join("rules.json")).expect("真源写在配置给的目录里"),
        )
        .unwrap();
        assert_eq!(v["count"], json!(1));
        let after: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            after["state_dir"],
            json!(state_dir.display().to_string()),
            "配置里已有的 `state_dir` 不得被改写（只做加法）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn mig_tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ebpdns-mig-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    /// **前进**：`config_version=2` + 带 `rules` 的 `config.json` ⇒
    /// ① 加法导入 `state/rules.json`（内容**逐字节**保留）；
    /// ② 删除 `config.json.rules` 镜像键；③ 版本提到 3。
    #[test]
    fn migrate_v2_to_v3_imports_rules_then_drops_the_mirror() {
        let root = mig_tmp("fwd");
        let state_dir = root.join("state");
        let cfg_path = root.join("config.json");
        let rules = json!([
            {"id": "r1", "match": "a.example", "action": "block"},
            {"id": "r2", "match": "b.example", "action": "group", "group": "domestic"}
        ]);
        let mut cfg = json!({
            "config_version": 2,
            "cache_size": 131072,
            "rules": rules.clone(),
        });
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        let (from, steps) = migrate_schema_at(&mut cfg, Some(state_dir.as_path()));
        assert_eq!(from, 2, "来源版本必须是 2");
        assert_eq!(cfg["config_version"], json!(4), "必须提到 4");
        assert!(
            cfg.get("rules").is_none(),
            "必须删除 `config.json.rules` 镜像键（2→3 的减法步骤）"
        );
        assert_eq!(cfg["state_dir"], json!("/var/lib/ebpdns/state"));
        assert_eq!(cfg["state_persist"], json!(true));
        assert!(!steps.is_empty());

        // ① 真源：**逐字节**保留规则数组（不归一化、不排序、不补 id）。
        let src = state_dir.join("rules.json");
        let v: Value = serde_json::from_slice(&std::fs::read(&src).expect("真源必须存在")).unwrap();
        assert_eq!(
            v.get("rules").unwrap(),
            &rules,
            "加法导入必须逐元素原样（不得重排/补字段）"
        );
        assert_eq!(v["count"], json!(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **幂等**：已经是 v4（当前版本）且真源已存在 ⇒ 不再产生任何迁移步骤。
    #[test]
    fn migrate_v2_to_v3_is_idempotent_when_already_migrated() {
        let root = mig_tmp("idem");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let rules = json!([{"id": "r1", "match": "a.example", "action": "block"}]);
        std::fs::write(
            state_dir.join("rules.json"),
            serde_json::to_vec(&json!({"version": 1, "count": 1, "rules": rules})).unwrap(),
        )
        .unwrap();
        let mut cfg = json!({"config_version": 4, "state_dir": state_dir.display().to_string()});
        let (from, steps) = migrate_schema_at(&mut cfg, Some(state_dir.as_path()));
        assert_eq!(from, 4);
        assert!(steps.is_empty(), "v4 且无镜像键 ⇒ 无步骤，实际 {steps:?}");
        assert!(cfg.get("rules").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.3.1（P3-04/P3-06）**：`v3→v4` 迁移补 `api.trusted_proxies` 子键，并把旧
    /// PUT 遗留的 `host:port` / `addr:port` 归一为 `host`/`addr` + `port`（等价改写）；
    /// 已是 v4 ⇒ 幂等（无步骤）。
    #[test]
    fn migrate_v3_to_v4_adds_trusted_proxies_and_normalizes_legacy_host_port() {
        let mut cfg = json!({
            "config_version": 3,
            "api": {"host": "0.0.0.0", "port": 8353, "token": ""},
            "upstreams": [
                {"id": "v4", "proto": "udp", "host": "1.1.1.1:5353", "addr": "1.1.1.1:5353", "port": 53},
                {"id": "v6", "proto": "udp", "host": "[2001:db8::1]:853", "port": 53},
                {"id": "name", "proto": "udp", "host": "dns.lan:53", "port": 53},
                {"id": "ok", "proto": "udp", "host": "8.8.8.8", "port": 53}
            ]
        });
        let (from, steps) = migrate_schema_at(&mut cfg, None);
        assert_eq!(from, 3);
        assert_eq!(cfg["config_version"], json!(4));
        assert_eq!(
            cfg["api"]["trusted_proxies"],
            json!([]),
            "P3-04：升级配置必须补 api.trusted_proxies 子键"
        );
        let ups = cfg["upstreams"].as_array().unwrap();
        assert_eq!(ups[0]["host"], json!("1.1.1.1"));
        assert_eq!(ups[0]["addr"], json!("1.1.1.1"), "addr 同形也必须归一");
        assert_eq!(ups[0]["port"], json!(5353), "内嵌端口必须写进 port");
        assert_eq!(ups[1]["host"], json!("2001:db8::1"), "[v6]:port 必须归一");
        assert_eq!(ups[1]["port"], json!(853));
        assert_eq!(ups[2]["host"], json!("dns.lan"), "hostname:port 必须归一");
        assert_eq!(ups[2]["port"], json!(53));
        assert_eq!(ups[3]["host"], json!("8.8.8.8"), "合法 host 不得被改写");
        assert_eq!(ups[3]["port"], json!(53));
        assert!(
            steps.iter().any(|s| s.contains("trusted_proxies")),
            "迁移步骤必须点名 trusted_proxies：{steps:?}"
        );
        assert!(
            steps.iter().filter(|s| s.contains("归一化上游")).count() == 3,
            "三条 legacy 上游各一步：{steps:?}"
        );
        // 幂等：再迁移一次 ⇒ 无步骤、值不变。
        let before = cfg.clone();
        let (from2, steps2) = migrate_schema_at(&mut cfg, None);
        assert_eq!(from2, 4);
        assert!(steps2.is_empty(), "v4 不得再次迁移：{steps2:?}");
        assert_eq!(cfg, before);

        // **2.3.3（P3-03）**：已是 v4 但残留旧 `host:port` ⇒ **同样归一**（与版本解耦）。
        let mut v4_residual = json!({
            "config_version": 4,
            "api": {"host": "127.0.0.1", "port": 8353, "token": "", "trusted_proxies": []},
            "upstreams": [
                {"id": "res", "proto": "udp", "host": "[2001:db8::2]:5353", "port": 53}
            ]
        });
        let (from4, steps4) = migrate_schema_at(&mut v4_residual, None);
        assert_eq!(from4, 4);
        assert_eq!(
            v4_residual["upstreams"][0]["host"],
            json!("2001:db8::2"),
            "v4 残留 [v6]:port 必须归一"
        );
        assert_eq!(v4_residual["upstreams"][0]["port"], json!(5353));
        assert!(
            steps4.iter().any(|s| s.contains("归一化上游")),
            "v4 残留形态必须出现在步骤里：{steps4:?}"
        );
    }

    /// **2.1.23（DEF-222-05）**：外部改写 `config.json` 之后**重新锚定提交点** ⇒
    /// 下一次启动**不再**判撕裂（2.1.22 会；无历史世代时甚至 TORN）。
    #[test]
    fn def222_05_reanchor_after_out_of_band_write_prevents_a_false_tear() {
        use ebpdns_server::state_store::StateStore;
        let root = mig_tmp("reanchor");
        let state_dir = root.join("state");
        let cfg_path = root.join("config.json");
        std::fs::create_dir_all(&state_dir).unwrap();
        let store = StateStore::open(&state_dir, 2).expect("open");

        // ① 建立一代（提交点里记的是 config.json 的初始内容）。
        let mut plan = std::collections::BTreeMap::new();
        plan.insert(
            cfg_path.clone(),
            serde_json::to_vec_pretty(&json!({"a": 1})).unwrap(),
        );
        store.commit(&plan, "test", 1000, 1).expect("commit");
        assert!(matches!(
            store.load(),
            ebpdns_server::state_store::LoadState::Committed(_)
        ));

        // ② 模拟 `migrate-config` / `--export-legacy`：**绕过 store** 直接改 config.json。
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({"a": 2})).unwrap(),
        )
        .unwrap();

        // ③ **不改锚点**：下一次启动必然判撕裂（这就是 2.1.22 的缺陷路径）。
        let s_before = StateStore::open(&state_dir, 2).expect("open2");
        assert!(
            matches!(
                s_before.load(),
                ebpdns_server::state_store::LoadState::Torn { .. }
                    | ebpdns_server::state_store::LoadState::RolledBack { .. }
            ),
            "**前提**：未重锚时外部改写必须被判成撕裂/回退（否则本用例没有覆盖缺陷）"
        );

        // ④ 重锚 ⇒ 提交点按磁盘现状重算摘要。
        let changed = ebpdns_server::state_store::reanchor_commit_after_external_write(
            &s_before,
            "migrate-config",
        )
        .expect("重锚必须成功");
        assert!(changed, "外部改写与提交点不一致 ⇒ 必须报告 changed=true");

        // ⑤ 再启动必须**健康**（Committed，且 revision 不变 —— 重锚不是新提交）。
        let s_after = StateStore::open(&state_dir, 2).expect("open3");
        match s_after.load() {
            ebpdns_server::state_store::LoadState::Committed(c) => {
                assert_eq!(c.revision, 1000, "重锚**不得**推进 revision");
                assert!(
                    c.writer.contains("migrate-config"),
                    "重锚必须留下审计痕迹（writer 追加后缀）：{}",
                    c.writer
                );
            }
            other => panic!("重锚后必须判 Committed，实际 {other:?}"),
        }
        // ⑥ 幂等：磁盘已与提交点一致 ⇒ 第二次重锚报告"无需变更"。
        assert!(
            !ebpdns_server::state_store::reanchor_commit_after_external_write(
                &s_after,
                "migrate-config"
            )
            .expect("二次重锚"),
            "已一致 ⇒ 必须报告 changed=false（幂等）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.1.23（DEF-222-06）**：`missing_default_keys` 必须**排除镜像/运行期键**
    /// ⇒ 两次 `migrate-config` 结果一致（2.1.22 会在第二次把 `rules: []` 补回来）。
    #[test]
    fn def222_06_missing_keys_exclude_the_rules_mirror_so_migration_is_idempotent() {
        // 一份"刚被 2→3 迁移删掉 rules 镜像键"的配置。
        let cfg = json!({"config_version": 3, "cache_size": 131072});
        let missing = missing_default_keys(&cfg);
        assert!(
            !missing.iter().any(|k| k == "rules"),
            "`rules` 是**被迁移删除的镜像键**，不得再当『缺失键』补回（那正是非幂等的根源）：{missing:?}"
        );
        assert!(
            !missing
                .iter()
                .any(|k| k == "rule_local_file" || k == "rule_sub_file"),
            "运行期注入的路径键不得写进配置文件：{missing:?}"
        );
        // 但它**仍然是** `default_config()` 的顶层键（键集一致性不受影响）。
        assert!(
            default_config().get("rules").is_some(),
            "`default_config()` 仍应带 `rules: []`（出厂模板的键集不变）"
        );
        // 反证：真·缺失键仍会被报出来（判据不是"永远返回空"）。
        let old = json!({"config_version": 2});
        let m2 = missing_default_keys(&old);
        assert!(
            m2.iter().any(|k| k == "cache_size" || k == "udp_workers"),
            "真正的缺失键必须仍被报出：{m2:?}"
        );
    }

    /// **回退（3 → 2）**：`--export-legacy` 把真源**逐字节**导回 `config.json.rules`，
    /// 并把 `config_version` 降回 2 ⇒ 2.1.21 二进制能读。
    #[test]
    fn export_legacy_round_trips_rules_byte_exact_and_downgrades_version() {
        let root = mig_tmp("back");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        // 真源里的规则**故意带奇怪形状**（键顺序、空串、多余键），验证"逐字节"。
        let raw_rules = json!([
            {"action": "block", "match": "z.example", "id": "rz", "extra": {"深": "值"}},
            {"match": "a.example", "action": "group", "group": "", "ip": ""}
        ]);
        std::fs::write(
            state_dir.join("rules.json"),
            serde_json::to_vec(&json!({
                "version": 1, "saved_at": 1, "count": 2, "rules": raw_rules.clone()
            }))
            .unwrap(),
        )
        .unwrap();
        let cfg_path = root.join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({"config_version": 3, "cache_size": 131072})).unwrap(),
        )
        .unwrap();

        let (n, bak, _ts) = main_state::export_legacy(&cfg_path, &state_dir).expect("导出必须成功");
        assert_eq!(n, 2);
        assert!(bak.is_file(), "必须先备份原文件");
        let out: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(out["config_version"], json!(2), "必须降到 2 供旧二进制读");
        assert_eq!(
            out["rules"], raw_rules,
            "导出的规则必须与真源**逐字节等价**（Value 往返不得改写形状）"
        );
        assert_eq!(out["cache_size"], json!(131072), "其它键必须原样保留");

        // 真源不存在 ⇒ **不改动任何文件**（fail-closed）。
        let cfg2 = root.join("config2.json");
        std::fs::write(&cfg2, b"{\"config_version\":3}").unwrap();
        let before = std::fs::read(&cfg2).unwrap();
        let e = main_state::export_legacy(&cfg2, &root.join("nope")).expect_err("必须报错");
        assert!(e.contains("不可读"), "错误必须指明真源不可读：{e}");
        assert_eq!(std::fs::read(&cfg2).unwrap(), before, "失败时不得改文件");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **启动期迁移**（`load()` 判为 `Legacy` 时走它）：删镜像键**且**写回磁盘、
    /// 并留 `.bak.<ts>`；真源缺失时**保留**镜像键（宁可留着也不丢规则）。
    #[test]
    fn startup_legacy_migration_writes_back_and_keeps_backup() {
        let root = mig_tmp("startup");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let cfg_path = root.join("config.json");
        let rules = json!([{"id": "r1", "match": "a.example", "action": "block"}]);
        let mut cfg = json!({"config_version": 2, "rules": rules.clone()});
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        let steps =
            main_state::migrate_legacy_rules(&mut cfg, Some(cfg_path.as_path()), &state_dir)
                .expect("迁移必须成功");
        assert!(cfg.get("rules").is_none(), "内存里的镜像键必须删掉");
        let disk: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert!(
            disk.get("rules").is_none(),
            "磁盘上的 `config.json` 也必须去掉镜像键"
        );
        let baks: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak."))
            .collect();
        assert_eq!(baks.len(), 1, "必须留一份 .bak.<ts>，步骤：{steps:?}");
        let src: Value =
            serde_json::from_slice(&std::fs::read(state_dir.join("rules.json")).unwrap()).unwrap();
        assert_eq!(src["rules"], rules);

        // 真源写不出来 ⇒ **保留**镜像键（fail-closed，不丢规则）。
        let root2 = mig_tmp("startup2");
        let cfg_path2 = root2.join("config.json");
        std::fs::write(
            &cfg_path2,
            serde_json::to_vec_pretty(&json!({"rules": rules})).unwrap(),
        )
        .unwrap();
        let mut cfg2 = json!({"rules": rules});
        // state_dir 指向一个**建不出来的**路径（路径上是一个普通文件）。
        let blocker = root2.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let _ = main_state::migrate_legacy_rules(&mut cfg2, Some(cfg_path2.as_path()), &blocker);
        assert!(
            cfg2.get("rules").is_some(),
            "真源写不出来时必须保留 `config.json.rules`（否则规则只剩内存一份）"
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    /// `state_dir` 解析优先级 + `state_persist` 真值语义。
    #[test]
    fn state_dir_precedence_and_state_persist_truth() {
        assert_eq!(
            main_state::resolve_state_dir(&json!({"state_dir": "/srv/ebpdns/state"})),
            PathBuf::from("/srv/ebpdns/state")
        );
        assert_eq!(
            main_state::resolve_state_dir(&json!({})),
            PathBuf::from(main_state::DEFAULT_STATE_DIR)
        );
        assert_eq!(
            main_state::resolve_state_dir(&json!({"state_dir": "   "})),
            PathBuf::from(main_state::DEFAULT_STATE_DIR),
            "空白串必须按'未配置'处理（不得相对 CWD 建目录）"
        );
        // `state_persist` 的真值语义（缺键 ⇒ 启用）。
        assert!(main_state::enabled_by_cfg(&json!({})));
        assert!(main_state::enabled_by_cfg(&json!({"state_persist": true})));
        assert!(!main_state::enabled_by_cfg(
            &json!({"state_persist": false})
        ));
        assert!(!main_state::enabled_by_cfg(
            &json!({"state_persist": "off"})
        ));
        assert!(!main_state::enabled_by_cfg(&json!({"state_persist": null})));
    }

    /// **3 → 2 回归启动一次**：`--export-legacy` 之后的 `config.json` 必须能通过
    /// `check-config` 的同一套判据（`validate_schema`），即"旧二进制真的能读"。
    #[test]
    fn exported_legacy_config_passes_schema_validation() {
        let root = mig_tmp("exportschema");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let rules = json!([{"id": "r1", "match": "a.example", "action": "block"}]);
        std::fs::write(
            state_dir.join("rules.json"),
            serde_json::to_vec(&json!({"version": 1, "count": 1, "rules": rules})).unwrap(),
        )
        .unwrap();
        let cfg_path = root.join("config.json");
        let mut base = default_config();
        base["config_version"] = json!(3);
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&base).unwrap()).unwrap();
        main_state::export_legacy(&cfg_path, &state_dir).expect("导出");

        let mut out: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        // 与 `run_check_config` 同一条路径：`migrate_schema_at(None)` + `validate_schema`。
        let (from, _steps) = migrate_schema_at(&mut out, None);
        assert_eq!(from, 2, "导出后来源版本必须是 2");
        let (_warn, err) = validate_schema(&out);
        assert!(err.is_empty(), "导出的 legacy 配置必须无 ERROR：{err:?}");
        // `check-config` 的一行提示必须**指明权威文件**。
        let hint = rules_source_hint(&cfg_path, &out);
        assert!(hint.contains("规则唯一真源"), "提示必须写明真源：{hint}");
        assert!(
            hint.contains("rules.json"),
            "提示必须给出真源文件名：{hint}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.1.50（阶段 2）**：`migrate-config` 必须把已移除的 `cache_policy=tinylfu`
    /// 真正改写成 `s3fifo`（而不是中止）—— 与启动/热重载共用 `take_removed_cache_policy`。
    #[test]
    fn migrate_config_rewrites_removed_tinylfu_policy_to_s3fifo() {
        let root = mig_tmp("tlfpolicy");
        let state_dir = root.join("state");
        let cfg_path = root.join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "config_version": 2,
                "cache_policy": "tinylfu",
                "rules": [{"id": "r1", "match": "tlf.example", "action": "block"}],
            }))
            .unwrap(),
        )
        .unwrap();
        let rc = run_migrate_config(
            Some(&cfg_path),
            false,
            false,
            false,
            false,
            Some(state_dir.as_path()),
            None,
        );
        assert_eq!(rc, MIGRATE_RC_OK, "tinylfu 旧值必须被回退后成功写回");
        let after: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(after["cache_policy"], json!("s3fifo"), "必须落盘为 s3fifo");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.1.50（阶段 2）**：`apply_cfg`（热重载/控制面覆盖路径）对已移除策略回退
    /// `s3fifo`；合法值不变，完全未知值仍按历史行为落 `lru`（启动前由
    /// `validate_schema` 挡住）。
    #[test]
    fn apply_cfg_falls_back_removed_cache_policy_to_s3fifo() {
        for old in [
            "tinylfu",
            "w-tinylfu",
            "wtinylfu",
            "partitioned",
            "partition",
        ] {
            let mut rc = ebpdns_resolver::config::ResolverConfig::default();
            apply_cfg(&mut rc, &json!({ "cache_policy": old }));
            assert_eq!(
                rc.cache_policy, "s3fifo",
                "apply_cfg({old}) 必须回退 s3fifo"
            );
        }
        // **2.2.0（能力 1）**：唯一策略是 S3-FIFO。任何其它取值（含历史 `lru`）都**不得**
        // 让运行期换引擎 —— `apply_cfg` 保持 `s3fifo` 并记 ERROR；写路径/启动会直接拒绝。
        let mut rc = ebpdns_resolver::config::ResolverConfig::default();
        apply_cfg(&mut rc, &json!({ "cache_policy": "lru" }));
        assert_eq!(rc.cache_policy, "s3fifo", "旧值不得让运行期换引擎");
        apply_cfg(&mut rc, &json!({ "cache_policy": "s3fifo" }));
        assert_eq!(rc.cache_policy, "s3fifo");
        apply_cfg(&mut rc, &json!({ "cache_policy": "nope" }));
        assert_eq!(rc.cache_policy, "s3fifo", "未知值同样保持 s3fifo");
    }

    /// **阶段 3-14**：`apply_cfg` 必须解析两个缓存键变体开关（否则控制面/热重载
    /// 写了也"不生效"）；缺失时保留默认（DNSSEC=开 / ECS=关），类型错时不得改动。
    #[test]
    fn apply_cfg_parses_cache_variant_switches() {
        let mut rc = ebpdns_resolver::config::ResolverConfig::default();
        assert!(rc.dnssec_cache_variants && !rc.ecs_cache_variants, "默认值");

        // 两个键都能被关/开（ECS=true 只打 WARN，不改键形态）。
        apply_cfg(
            &mut rc,
            &json!({ "dnssec_cache_variants": false, "ecs_cache_variants": true }),
        );
        assert!(
            !rc.dnssec_cache_variants,
            "dnssec_cache_variants=false 必须生效"
        );
        assert!(rc.ecs_cache_variants, "ecs_cache_variants=true 必须被接收");

        // 缺失 ⇒ 保留现值（apply_cfg 是"叠加"语义，不重置未提交的键）。
        apply_cfg(&mut rc, &json!({}));
        assert!(!rc.dnssec_cache_variants);
        assert!(rc.ecs_cache_variants);

        // 无法解析的形态 ⇒ 忽略（不 panic、不改值）；写路径的严格类型判定在
        // `validate_write`（`PUT /api/config` 会用它判 400）。
        //
        // 注意：`apply_cfg` 的 `v_bool` 是**宽松**口径（历史上为兼容旧前端 checkbox
        // 的 "true"/"1"/"yes"/"on" 字符串），因此这里刻意用**真的解析不了**的值。
        apply_cfg(
            &mut rc,
            &json!({ "dnssec_cache_variants": "maybe", "ecs_cache_variants": {} }),
        );
        assert!(!rc.dnssec_cache_variants);
        assert!(rc.ecs_cache_variants);

        // 出厂 `default_config()` 里两个键必须存在且与结构体默认一致（模板门禁的第三条腿）。
        let dft = default_config();
        assert_eq!(dft["dnssec_cache_variants"], json!(true));
        assert_eq!(dft["ecs_cache_variants"], json!(false));
        let mut fresh = ebpdns_resolver::config::ResolverConfig::default();
        apply_cfg(&mut fresh, &dft);
        assert!(fresh.dnssec_cache_variants);
        assert!(!fresh.ecs_cache_variants);
    }

    /* ===================================================================== */
    /* 2.4.0 · P2-01（非 UTF-8 路径的备份/迁移名必须保留原始字节）             */
    /* 2.4.0 · P3-01（非 UTF-8 长名的有界派生 ≤ NAME_MAX）                     */
    /* 2.4.0 · P3-02（不达标隔离目录先尝试收窄）                               */
    /* ===================================================================== */

    /// **2.4.0（P2-01）**：配置路径的**目录部分**含非 UTF-8 字节时，启动备份/迁移备份路径必须
    /// 保留原始字节。2.3.9 用 `Path::display()` 拼新名字 ⇒ 目录里的非 UTF-8 字节被换成
    /// U+FFFD ⇒ 目标目录不存在 ⇒ 启动 `exit(2)`（而恢复指引 `migrate-config` 同样 ENOENT）。
    #[test]
    fn p2_01_backup_paths_preserve_non_utf8_dir() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = mig_tmp("p201-nonutf8dir");
        let raw = root.join(OsString::from_vec(b"d\xff".to_vec()));
        std::fs::create_dir_all(&raw).unwrap();
        let cfg = raw.join("config.json");
        std::fs::write(&cfg, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&cfg, 0o640);

        let bak_base = backup_bak_base(&cfg, "v4");
        assert_eq!(
            bak_base.parent().unwrap().as_os_str().as_bytes(),
            raw.as_os_str().as_bytes(),
            "备份基名必须保留目录的原始字节"
        );
        assert_eq!(
            bak_base.file_name().unwrap().as_bytes(),
            OsStr::new("config.json.bak.v4").as_bytes()
        );
        let bak = create_unique_startup_backup(&cfg, &bak_base, 1_760_000_500).unwrap();
        assert!(bak.is_file(), "备份必须真的落在原始目录里");
        assert_eq!(mode_of(&bak), 0o640);

        let mb = migrate_config_backup_path(&cfg, 1_760_000_500);
        let mt = migrate_config_tmp_path(&cfg);
        for p in [&mb, &mt] {
            assert_eq!(
                p.parent().unwrap().as_os_str().as_bytes(),
                raw.as_os_str().as_bytes(),
                "migrate 路径必须保留目录原始字节：{}",
                p.display()
            );
        }
        assert_eq!(
            mb.file_name().unwrap().as_bytes(),
            OsStr::new("config.json.bak.1760000500").as_bytes()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.4.0（P3-01）**：非 UTF-8 **长**文件名的有界派生必须 ≤ `NAME_MAX`（2.3.9 原样返回，
    /// 再被 `display()` 展开成 U+FFFD 后超过 255 ⇒ `ENAMETOOLONG`）。
    #[test]
    fn p3_01_non_utf8_long_name_is_bounded() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = mig_tmp("p301-nonutf8long");
        let mut name = vec![b'x'; 240];
        name.push(0xff);
        name.extend_from_slice(b".json"); // 246 B
        let cfg = root.join(std::ffi::OsString::from_vec(name));
        std::fs::write(&cfg, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&cfg, 0o640);

        let bak_base = backup_bak_base(&cfg, "v4");
        let bak = create_unique_startup_backup(&cfg, &bak_base, 1_760_000_600).unwrap();
        for p in [&cfg, &bak] {
            assert!(
                file_name_len(p) <= NAME_MAX_BYTES,
                "文件名必须 ≤ NAME_MAX：{}",
                p.display()
            );
        }
        // 派生名 = 原始字节的前 216 B + '-' + 16 hex（不经过 U+FFFD 展开），再拼 ".bak.v4"。
        let base_name = bak_base.file_name().unwrap().as_bytes();
        assert!(base_name.starts_with(&vec![b'x'; 216]));
        assert_eq!(base_name.len(), BACKUP_CFG_NAME_MAX + ".bak.v4".len());
        let mb = migrate_config_backup_path(&cfg, 1_760_000_700);
        let mt = migrate_config_tmp_path(&cfg);
        assert!(file_name_len(&mb) <= NAME_MAX_BYTES, "{}", mb.display());
        assert!(file_name_len(&mt) <= NAME_MAX_BYTES, "{}", mt.display());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.4.0（P2-01）**：`migrate-config` 对**非 UTF-8 目录**必须能建备份/写回（启动备份失败
    /// 时的恢复指引就是它；2.3.9 两条路径同样 ENOENT，构成"恢复路径也不可用"）。
    #[test]
    fn p2_01_migrate_config_non_utf8_dir() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = mig_tmp("p201-mig-nonutf8");
        let raw = root.join(OsString::from_vec(b"d\xff".to_vec()));
        std::fs::create_dir_all(&raw).unwrap();
        let cfg = raw.join("config.json");
        std::fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "config_version": 2,
                "rules": [{"id": "rl", "match": "nonutf8.example", "action": "block"}],
            }))
            .unwrap(),
        )
        .unwrap();
        let state_dir = root.join("state");
        let rc = run_migrate_config(
            Some(&cfg),
            false,
            false,
            false,
            false,
            Some(state_dir.as_path()),
            None,
        );
        assert_eq!(rc, MIGRATE_RC_OK, "非 UTF-8 目录必须能完成迁移（rc={rc}）");
        let mut backups = 0;
        for e in std::fs::read_dir(&raw).unwrap() {
            let n = e.unwrap().file_name();
            if n.as_bytes().starts_with(b"config.json.bak.") {
                backups += 1;
            }
        }
        assert_eq!(backups, 1, "备份必须落在原始目录里");
        assert!(
            state_dir.join("rules.json").is_file(),
            "规则真源必须落到显式 state_dir"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// **2.4.0（P3-02）**：服务自己拥有的 0755 隔离目录应先被收窄到 0700，再按 P3-01 完成
    /// 被打断的 move（2.3.9 只判不修：永远留在 insecure 分支，副本留在 0755 目录里）。
    #[test]
    fn p3_02_insecure_owned_quarantine_dir_is_secured() {
        let root = mig_tmp("p302-secure");
        let src = root.join("config.json");
        std::fs::write(&src, br#"{"api":{"token":"tok"}}"#).unwrap();
        set_mode(&src, 0o640);
        let old = root.join("config.json.bak.v4-1700000300");
        std::fs::write(&old, br#"{"api":{"token":"leak"}}"#).unwrap();
        set_mode(&old, 0o644);
        let qdir = root.join(".backup-quarantine");
        std::fs::create_dir(&qdir).unwrap();
        set_mode(&qdir, 0o755);
        std::fs::hard_link(&old, qdir.join("1700000000-999-x")).unwrap();

        let stats = harden_startup_backup_permissions(Some(&src));
        assert_eq!(stats.quarantine_insecure, 0, "{stats:?}");
        assert_eq!(stats.repaired_moves, 1, "{stats:?}");
        assert_eq!(mode_of(&qdir), 0o700, "隔离目录必须先被收窄");
        assert!(!old.exists(), "move 必须完成（原路径消失）");
        let qcopy = std::fs::read_dir(&qdir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(mode_of(&qcopy), 0o600);
        let _ = std::fs::remove_dir_all(&root);
    }

    /* ===================================================================== */
    /* 2.4.1 · P2-01（非 UTF-8 目录：注入值不得被 display() 破坏）              */
    /* 2.4.1 · P2-02（相对 --config：注入值必须绝对化，避免二次拼接）           */
    /* 2.4.1 · P3-01（非 UTF-8 --state-dir 不得写成 U+FFFD）                    */
    /* ===================================================================== */

    /// **2.4.1（P2-02）**：`--config sub/config.json`（相对路径）时，注入的规则/订阅路径
    /// 必须是**绝对**路径。2.4.0 注入 `sub/rules_local.json`，而消费侧（F30）按 config.json
    /// 所在目录解析相对值 ⇒ 实际 `sub/sub/rules_local.json`（镜像/订阅明细写到错误嵌套目录）。
    #[test]
    fn p2_02_migrate_cfg_relative_config_injects_absolute_paths() {
        let mut cfg = json!({"config_version": 4});
        let report = migrate_cfg(&mut cfg, Some(std::path::Path::new("sub/config.json")));
        assert_eq!(report.injected_path_keys, 2);
        let cwd = std::env::current_dir().unwrap();
        for (key, name) in [
            ("rule_local_file", "rules_local.json"),
            ("rule_sub_file", "rules_sub.json"),
        ] {
            let v = cfg[key].as_str().unwrap();
            assert!(
                std::path::Path::new(v).is_absolute(),
                "{key} 必须是绝对路径（got {v}）"
            );
            assert_eq!(std::path::Path::new(v), cwd.join("sub").join(name), "{key}");
        }
    }

    /// **2.4.1（P2-01）**：配置**目录**含非 UTF-8 字节时，注入值必须是**相对文件名**
    /// （ASCII，字节保真；消费侧按 config.json 同目录解析）—— 2.4.0 的 `display()` 会把
    /// 目录里的非法字节换成 U+FFFD，注入值指向不存在的目录。
    #[test]
    fn p2_01_migrate_cfg_non_utf8_dir_injects_relative_names() {
        use std::os::unix::ffi::OsStringExt;
        let mut cfg = json!({"config_version": 4});
        let dir = std::ffi::OsString::from_vec(b"d\xff".to_vec());
        let path = std::path::PathBuf::from(dir).join("config.json");
        let report = migrate_cfg(&mut cfg, Some(&path));
        assert_eq!(report.injected_path_keys, 2);
        assert_eq!(cfg["rule_local_file"], json!("rules_local.json"));
        assert_eq!(cfg["rule_sub_file"], json!("rules_sub.json"));
    }

    /// **2.4.1（P3-01）**：`--state-dir` 非 UTF-8 且本次会把 `state_dir` 写进配置 ⇒
    /// **拒绝**（rc=2，未改动任何文件）。2.4.0 会把它写成 U+FFFD ⇒ 下次启动指向不存在的目录。
    #[test]
    fn p3_01_migrate_config_refuses_non_utf8_state_dir() {
        use std::os::unix::ffi::OsStringExt;
        let root = mig_tmp("p301-nonutf8-state");
        let cfg_path = root.join("config.json");
        let body = serde_json::to_vec_pretty(&json!({
            "config_version": 2,
            "rules": [{"id": "r1", "match": "x.example", "action": "block"}],
        }))
        .unwrap();
        std::fs::write(&cfg_path, &body).unwrap();
        let state_dir = root.join(std::ffi::OsString::from_vec(b"st\xff".to_vec()));
        let rc = run_migrate_config(
            Some(&cfg_path),
            false,
            false,
            false,
            false,
            Some(state_dir.as_path()),
            None,
        );
        assert_eq!(
            rc, MIGRATE_RC_CONFIG,
            "非 UTF-8 state_dir 必须 fail-closed，不能写坏配置"
        );
        assert_eq!(
            std::fs::read(&cfg_path).unwrap(),
            body,
            "拒绝时必须未改动任何文件"
        );
        assert!(!state_dir.exists(), "拒绝时不得创建 state 目录/写规则真源");
        let _ = std::fs::remove_dir_all(&root);
    }
}
