# ebpdns Makefile（Rust 版；版本单一来源见 Cargo.toml）
# 源码树：make build / wasm / test / package / check-all
# 预编译包：make install / uninstall
SHELL := /bin/bash
export PATH := $(HOME)/.cargo/bin:$(PATH)

# 版本单一来源 = 根 Cargo.toml 的 [workspace.package] version（见 README「版本」）。
# 改版本时本行、packaging/install.sh、systemd Description、README 必须同步。
PKG      := ebpdns-2.5.8
WEB_DIR  := web
DIST     := $(WEB_DIR)/dist

.PHONY: help build wasm test clippy fmt check check-all check-all-selftest install uninstall package clean

help:
	@echo "build     构建 release 二进制（嵌入前端）"
	@echo "wasm      构建 WASM 前端到 $(DIST)"
	@echo "test      cargo test 全量"
	@echo "check     clippy(-D warnings) + fmt --check + test"
	@echo "check-all 一次跑完全部门禁（scripts/check_all.sh：版本+文档门禁 / fmt / clippy / test / dist 新鲜度）"
	@echo "check-all-selftest 门禁自己的门禁（scripts/check_all_selftest.sh：开关组合 + 负向对照）"
	@echo "install   预编译包安装（等价 ./install.sh）"
	@echo "package   生成预编译包与源码包"

# ---- 源码构建 ----
# release 构建通过 scripts/_repro_flags.sh 注入 --remap-path-prefix；
# 交付链还会把源码播种到固定构建路径 /build/ebpdns 再构建。
# SOURCE_DATE_EPOCH 取自 BUILD_EPOCH，用于固定 rust-embed 元数据。
# 预编译包里没有 scripts/ ⇒ $(shell …) 用 [ -f ] 兜底。
REPRO_FLAGS := $(shell [ -f scripts/_repro_flags.sh ] && bash scripts/_repro_flags.sh "$(CURDIR)")
REPRO_FLAGS_WASM := $(shell [ -f scripts/_repro_flags.sh ] && bash scripts/_repro_flags.sh "$(CURDIR)" --wasm)
SOURCE_DATE_EPOCH := $(shell cat BUILD_EPOCH 2>/dev/null)

build: wasm
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" RUSTFLAGS="$(REPRO_FLAGS)" cargo build --release --bin ebpdns --features embed-frontend

wasm:
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" RUSTFLAGS="$(REPRO_FLAGS_WASM)" ./$(WEB_DIR)/build.sh

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all --check

check: fmt clippy test

check-all:
	bash scripts/check_all.sh

check-all-selftest:
	bash scripts/check_all_selftest.sh

# ---- 预编译包安装 ----
install:
	./install.sh start

uninstall:
	./install.sh uninstall

# ---- 打包（在源码树根目录执行）----
package:
	./scripts/make_packages.sh

clean:
	cargo clean
	rm -rf $(WEB_DIR)/target $(DIST)
