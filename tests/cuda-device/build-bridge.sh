#!/usr/bin/env bash
# Build a disposable, instrumented libkrun without modifying the submodule.
set -euo pipefail
cd "$(dirname "$0")"
: "${KRUN:=../../libkrun}"
: "${BRIDGE_DIR:?Set BRIDGE_DIR to a new directory outside the source tree}"
[[ $(uname -sm) == 'Linux x86_64' && $EUID != 0 ]]
mkdir -m 700 -- "$BRIDGE_DIR"
pin=$(git rev-parse HEAD:libkrun)
git -C "$KRUN" archive "$pin" | tar xf - -C "$BRIDGE_DIR"
patch -d "$BRIDGE_DIR" -p1 <libkrun-test.patch
# Build from the same sources as the broker, without changing the checkout.
crate=$(realpath ../../crates/smol-nvidia)
printf '\n[dependencies.smol-nvidia]\npath = "%s"\n' "$crate" >>"$BRIDGE_DIR/src/vmm/Cargo.toml"
# Keep the VMM output inside the disposable tree even if the CLI target
# directory was overridden by the caller.
unset CARGO_TARGET_DIR
if [[ -n ${LINUX_GLIBC:-} ]]; then
    cd "$BRIDGE_DIR"
    PKG_CONFIG_ALLOW_CROSS=1 cargo zigbuild --release \
        --target "x86_64-unknown-linux-gnu.$LINUX_GLIBC" --features blk,net,input
    mkdir -p target/release
    cp target/x86_64-unknown-linux-gnu/release/libkrun.so target/release/
else
    make -C "$BRIDGE_DIR" BLK=1 NET=1 INPUT=1
fi
