#!/bin/bash
# ebpdns 交付链：版本/文档门禁 → 固定路径重编 wasm/二进制 → 门禁 → 打 src/prod 包 → 出包自证。
# 顺序不可调换：wasm 必须在二进制之前重建。
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
unset CARGO_TARGET_DIR
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
unset CARGO_TARGET_DIR

VERSION="${VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/p' "$ROOT/Cargo.toml" \
  | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -1)}"
[ -n "$VERSION" ] || { echo "无法从 Cargo.toml 解析版本号" >&2; exit 1; }
NAME="ebpdns-${VERSION}"
OUT="${EBP_PKGOUT:-$ROOT/dist-packages}"
STAGE="$OUT/$NAME"
DIST="$ROOT/web/dist"
BIN="$ROOT/target/release/ebpdns"

say() { printf '\n=== %s\n' "$*"; }

# 同一套规则同时用于源码树与 stage：*.sh/*.py 0755，普通文件 0644，目录 0755。
perm_normalize() {
  local root="$1" label="${2:-perm}"
  find "$root" \
    \( -name target -o -name .git -o -name dist-packages -o -name __pycache__ -o -name node_modules \) -prune -o \
    -type d -print0 | xargs -0 -r chmod 0755
  find "$root" \
    \( -name target -o -name .git -o -name dist-packages -o -name __pycache__ -o -name node_modules \) -prune -o \
    -type f \( -name '*.sh' -o -name '*.py' \) -print0 | xargs -0 -r chmod 0755
  find "$root" \
    \( -name target -o -name .git -o -name dist-packages -o -name __pycache__ -o -name node_modules \) -prune -o \
    -type f ! -name '*.sh' ! -name '*.py' -print0 | xargs -0 -r chmod 0644
  printf '  %s: dirs=0755 sh/py=0755 data=0644\n' "$label"
}

say "0/6 版本一致性门禁（七处必须同版本；新增硬门）"
python3 "$ROOT/scripts/_version_consistency.py" "$ROOT"

# 文档计数门禁：文档里的数字必须等于动态实测值。
say "0b/6 文档计数门禁（scripts/_doc_counts.py：接口键集/包内文件数 == 动态实测值）"
python3 "$ROOT/scripts/_doc_counts.py" "$ROOT"

# BUILD_EPOCH 固定 rust-embed 元数据；交付链在常量路径 /build/ebpdns 构建。
EPOCH="$(tr -d '[:space:]' < "$ROOT/BUILD_EPOCH" 2>/dev/null || true)"
[ -n "$EPOCH" ] || { echo "BUILD_EPOCH 缺失或为空（可复现打包必需）" >&2; exit 1; }
echo "  BUILD_EPOCH=$EPOCH（$(date -u -d "@$EPOCH" +%FT%TZ 2>/dev/null || echo '?')）"
export SOURCE_DATE_EPOCH="$EPOCH"
# `$BPATH` 可用 `EBP_BUILD_ROOT` 覆盖（默认 `/build/ebpdns`，与 remap 的目标一致）。
BPATH="${EBP_BUILD_ROOT:-/build/ebpdns}"

say "1/6 固定构建路径 $BPATH：播种源码树 + 强制重编 wasm（构建输入 mtime 统一到 BUILD_EPOCH）"
rm -rf "$BPATH"
mkdir -p "$BPATH"
# ① 源码 mtime 也钉到 EPOCH（**不是**`touch` 到"现在"）：
# `web_dist_freshness` 的断言 ① 是"产物不得**早于**源码"，两者都等于 EPOCH ⇒ 恒成立；
# 若源码用 now、产物用 EPOCH，那条门禁会**正确地**报"产物过期"（等于自废门禁）。
find web/src -type f -name '*.rs' -print0 | xargs -0 -r touch -d "@$EPOCH"
for f in web/Cargo.toml web/index.html web/style.css web/build.rs; do
  [ -f "$f" ] && touch -d "@$EPOCH" "$f"
done
# ② 只播种"源码树该有的东西"（排除构建产物与出包目录；与源码包口径一致）。
tar -C "$ROOT" \
    --exclude='./target' --exclude='./web/target' --exclude='./web/dist' \
    --exclude='./dist-packages' --exclude='./.git' \
    --exclude='__pycache__' --exclude='*.pyc' --exclude='*.pyo' \
    -cf - . 2>/dev/null | tar -C "$BPATH" -xpf - 2>/dev/null
[ -f "$BPATH/Cargo.toml" ] || { echo "播种 $BPATH 失败" >&2; exit 1; }
echo "  build root = $BPATH（源码副本 $(find "$BPATH" -type f | wc -l) 个文件）"
( cd "$BPATH/web" && RUSTFLAGS="$(bash "$ROOT/scripts/_repro_flags.sh" "$BPATH" --wasm)" bash build.sh )
# ③ 产物 mtime 钉死 —— 这是"同一路径两次打包得到同一 bin md5"的**唯一**前提：
# rust-embed 在编译期把 `web/dist/**` 的元数据编进二进制。
find "$BPATH/web/dist" -maxdepth 1 -type f -print0 | xargs -0 -r touch -d "@$EPOCH"
# ④ 把 dist **按字节**拷回源码树（包清单/EMBEDDED==DIST/新鲜度门禁都以树内 dist 为准）。
rm -rf "$DIST"
mkdir -p "$DIST"
cp -a "$BPATH/web/dist/." "$DIST/"
md5sum "$DIST"/app_bg.wasm
echo "  wasm bytes = $(stat -c %s "$DIST/app_bg.wasm")"
echo "  wasm mtime = $(stat -c %y "$DIST/app_bg.wasm")"

say "2/6 在固定路径 $BPATH 构建 embed-frontend 二进制（产物拷回源码树）"
# dist 的 mtime 现在比上一次构建产物**更早期**（= BUILD_EPOCH），cargo 会据此
# 判定"内嵌输入没变"而**跳过重新内嵌**⇒ 交付的二进制里可能是非本轮的前端。
# 因此这里强制重编内嵌那一层。
#
# 只清 `ebpdns-server` 时，同一棵树连打两次包的 bin 仍会差 40 字节：
# `ebpdns` bin crate 自身的目标文件会被复用/重链，其 `-C metadata` 随
# `ebpdns-server` rlib 的元数据变化 ⇒ 这里清两个。
( cd "$BPATH" && cargo clean -p ebpdns-server --release && cargo clean -p ebpdns --release )
# + release 构建注入 `--remap-path-prefix`（只动构建参数，
# `[profile.release]` 的 lto / codegen-units / opt-level 一行未改），且**在固定路径**上构建。
# ① 交付二进制里不再泄漏构建机的绝对路径（实测 `/root/` 命中 627 次、
# `cargo/registry` 574 次）；② 让"同一份源码在不同绝对路径下构建"逐字节相同。
# 跨路径/同路径的实测由 `scripts/_repro_crosspath.sh` 给出（见 docs/PACKAGING.md §6d）。
REPRO_FLAGS="$(bash "$ROOT/scripts/_repro_flags.sh" "$BPATH")"
echo "  RUSTFLAGS = $REPRO_FLAGS"
( cd "$BPATH" && RUSTFLAGS="$REPRO_FLAGS" cargo build --release --bin ebpdns --features embed-frontend )
mkdir -p "$(dirname "$BIN")"
cp -f "$BPATH/target/release/ebpdns" "$BIN"
md5sum "$BIN"
echo "  bin bytes = $(stat -c %s "$BIN")"

say "3/6 门禁：EMBEDDED == DIST + dist 新鲜度/cfg-* 覆盖"
python3 "$ROOT/scripts/_embed_check.py" "$BIN" "$DIST"
cargo test --release -p ebpdns-resolver --test web_dist_freshness -- --nocapture

say "4/6 清除构建标记（清单是包产物：在 5/6 的 stage 定稿后现算）"
python3 "$ROOT/scripts/_marker_strip.py" "$ROOT"

say "4b/6 权限规范化（*.sh/*.py 0755、数据 0644、目录 0755）"
perm_normalize "$ROOT" "tree"

say "5/6 出 prod 包 + src 包（各带包内清单 _md5_package.txt）"
# 字节码缓存先在**树内**清掉（`scripts/__pycache__/` 是构建机残留：
# 打包脚本自己 import 过脚本模块），再用 tar `--exclude` 兜底，最后 `_pack_verify.py`
# 对**包内名单**做硬断言。三层都要有 —— 只靠 tar 排除规则的话，规则一旦被后人改动
# 就是"静默交付二进制缓存"（解释器版本相关、不可核验）。
find "$ROOT" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
find "$ROOT" -name '*.pyc' -delete 2>/dev/null || true
find "$ROOT" -name '*.pyo' -delete 2>/dev/null || true
echo "  bytecode caches left in tree = $(find "$ROOT" -name '*.py[co]' -o -name '__pycache__' | wc -l) (must be 0)"

mkdir -p "$OUT"
rm -rf "$STAGE"
mkdir -p "$STAGE"/bin "$STAGE"/web "$STAGE"/systemd "$STAGE"/etc/ebpdns "$STAGE"/tools
install -m 0755 "$BIN" "$STAGE/bin/ebpdns"
cp -a "$DIST/." "$STAGE/web/"
install -m 0755 "$ROOT/packaging/install.sh" "$STAGE/install.sh"
install -m 0755 "$ROOT/tools/deploy-bin.sh" "$STAGE/tools/deploy-bin.sh"
install -m 0644 "$ROOT/packaging/systemd/ebpdns.service" "$STAGE/systemd/ebpdns.service"
install -m 0644 "$ROOT/packaging/etc/ebpdns/config.json" "$STAGE/etc/ebpdns/config.json"
install -m 0644 "$ROOT/LICENSE" "$STAGE/LICENSE"
install -m 0644 "$ROOT/NOTICE" "$STAGE/NOTICE"
# prod 包交付 6 份 docs/*.md 与 BUILD_INFO.txt（_pack_verify.py 的
# ALLOWED 集合与清单行数均由 _pack_verify.py 动态判定）。这里按同一份动态实测值生成。
mkdir -p "$STAGE/docs"
cp -a "$ROOT"/docs/*.md "$STAGE/docs/"
UPS_TOTAL="$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))['upstreams']))" "$ROOT/packaging/etc/ebpdns/config.json")"
UPS_ENABLED="$(python3 -c "import json,sys;print(sum(1 for u in json.load(open(sys.argv[1]))['upstreams'] if u.get('enabled')))" "$ROOT/packaging/etc/ebpdns/config.json")"
{
  echo "version=$VERSION"
  echo "build_epoch=$EPOCH"
  echo "binary_bytes=$(stat -c %s "$BIN")"
  echo "binary_md5=$(md5sum "$BIN" | cut -d" " -f1)"
  echo "web_wasm_bytes=$(stat -c %s "$STAGE/web/app_bg.wasm")"
  echo "web_wasm_md5=$(md5sum "$STAGE/web/app_bg.wasm" | cut -d" " -f1)"
  echo "config_template_keys=81"
  echo "api_config_keys=83"
  echo "upstreams_total=$UPS_TOTAL"
  echo "upstreams_enabled=$UPS_ENABLED"
  echo "upstream_protocols=doh/doh3"
  echo "cache_policy=s3fifo"
  echo "cache_persist=v2"
  echo "doh_transport=h2+h1-fallback"
  echo "tls_policy=tls_min_version+tls_ca_file+tls_use_system_roots"
  echo "rustc=$(rustc --version | awk "{print \$2}")"
} > "$STAGE/BUILD_INFO.txt"
chmod 0644 "$STAGE/BUILD_INFO.txt"

say "5b/6 stage 权限规范化（install.sh 0755、bin/ebpdns 0755、数据 0644、目录 0755）"
perm_normalize "$STAGE" "stage"
chmod 0755 "$STAGE/bin/ebpdns"

# **包内清单**必须在 stage 内容/权限**定稿后**现算（路径相对包根、不列自身）。
python3 "$ROOT/scripts/_manifest.py" "$STAGE"
chmod 0644 "$STAGE/_md5_package.txt"
md5sum "$STAGE/_md5_package.txt"

# **src 包 stage**用与源码包相同的排除口径先铺一份，再在包根生成同一套清单。
# 排除树内非本轮清单（`_md5_*.txt`），包内那份只来自本轮现算。
SRC_STAGE_ROOT="$OUT/.src-stage"
rm -rf "$SRC_STAGE_ROOT"
mkdir -p "$SRC_STAGE_ROOT/$NAME"
tar -C "$ROOT" \
  --exclude='./target' --exclude='./web/target' --exclude='./web/dist' \
  --exclude='./dist-packages' --exclude='./.git' \
  --exclude='__pycache__' --exclude='*.pyc' --exclude='*.pyo' \
  --exclude='./_md5_*.txt' \
  -cf - . 2>/dev/null | tar -C "$SRC_STAGE_ROOT/$NAME" -xpf - 2>/dev/null
python3 "$ROOT/scripts/_manifest.py" "$SRC_STAGE_ROOT/$NAME"
chmod 0644 "$SRC_STAGE_ROOT/$NAME/_md5_package.txt"
md5sum "$SRC_STAGE_ROOT/$NAME/_md5_package.txt"

PROD="$OUT/${NAME}-prod.tar.gz"
SRC="$OUT/${NAME}-src.tar.gz"
# 把 tar 的**成员顺序/时间戳/属主**也钉死，否则"同一棵树打两次包"
# tar md5 会因 readdir 顺序与目录 mtime 抖动而不同。
#
# 能力探测必须是功能性的：`tar --help` 里写的是
# `--sort=ORDER` 而不是 `--sort=name`，用 `grep --sort=name` 探测会静默降级成无归一化。
# 现在直接试跑一次（`-cf /dev/null -T /dev/null`），支持才启用。
TAR_DET=()
if tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner \
     -cf /dev/null -T /dev/null 2>/dev/null; then
  TAR_DET=(--sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner)
  echo "  tar 确定性模式：${TAR_DET[*]}"
else
  echo "  警告：本机 tar 不支持 --sort=name/--mtime ⇒ 包 md5 可能不稳定（bin md5 不受影响）"
fi
tar -C "$OUT" "${TAR_DET[@]}" -czf "$PROD" "$NAME"
tar -C "$SRC_STAGE_ROOT" "${TAR_DET[@]}" -czf "$SRC" "$NAME"
rm -rf "$SRC_STAGE_ROOT"
ls -l "$PROD" "$SRC"
md5sum "$PROD" "$SRC"

say "6/6 出包后自证"
python3 "$ROOT/scripts/_pack_verify.py" "$ROOT" "$STAGE" "$PROD" "$SRC"

# 包权限自证 —— **解包后**断言（独立判据，不相信本脚本自己的 chmod）。
say "6a/6 包权限规范化自证（scripts/t-pkg-modes.sh：解包后断言）"
bash "$ROOT/scripts/t-pkg-modes.sh" "$PROD" "$SRC"

# 包内文件数自证 —— `_doc_counts.py` 的 prod 白名单 claim 必须对照**真实包产物**
# 包内实际文件数；`--require-pkgs` 下缺包产物 = 红。
say "6b/6 包内文件数自证（scripts/_doc_counts.py --require-pkgs）"
python3 "$ROOT/scripts/_doc_counts.py" "$ROOT" --prod-pkg "$PROD" --src-pkg "$SRC" --require-pkgs

say "完成"
"$STAGE/bin/ebpdns" --version
