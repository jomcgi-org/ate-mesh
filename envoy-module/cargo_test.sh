#!/usr/bin/env bash
# Run the Rust tests of the module: everything without the Envoy ABI, then the
# loom model of the stream registry. Cargo.toml does not build alone, so derive
# one crate for each run. CARGO_TARGET_DIR keeps the build between runs.
set -euo pipefail

module=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$module/target}

crate() {
	mkdir "$work/$1"
	sed -e "s|^name = \"mesh-envoy\"\$|name = \"$1\"|" \
		-e "s|^name = \"mesh_envoy\"\$|name = \"${1//-/_}\"|" \
		-e "s|^crate-type = .*|path = \"$module/src/$2\"|" \
		"$module/Cargo.toml" >"$work/$1/Cargo.toml"
	cp "$module/Cargo.lock" "$work/$1/Cargo.lock"
	# Cargo renames the root package in the lock. Each other crate must keep its pin.
	cargo fetch --manifest-path "$work/$1/Cargo.toml"
	if grep '^checksum = ' "$work/$1/Cargo.lock" | grep -vxFf <(grep '^checksum = ' "$module/Cargo.lock"); then
		echo 'Cargo.lock does not pin each crate.' >&2
		exit 1
	fi
}

# The random histories of state_test.rs and the loom model are slow in a debug build.
crate mesh-core core.rs
cargo test --lib --release --locked --manifest-path "$work/mesh-core/Cargo.toml"
crate mesh-state state.rs
RUSTFLAGS='--cfg loom' CARGO_TARGET_DIR=$CARGO_TARGET_DIR/loom \
	cargo test --lib --release --locked --manifest-path "$work/mesh-state/Cargo.toml"
