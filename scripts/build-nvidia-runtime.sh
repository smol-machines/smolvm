#!/usr/bin/env bash
# Build the Linux x86-64 GPU runtime from the pinned submodules. The
# two VMMs share a guest kernel. Only GPU boots enable its driver.
set -euo pipefail
dest=$(realpath -m "${1:?destination directory required}")
cd "$(dirname "$0")/.."
[[ $(uname -sm) == 'Linux x86_64' && $EUID != 0 ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export FW="$tmp/firmware" BRIDGE_DIR="$tmp/bridge"
bash tests/cuda-device/build-firmware.sh
bash tests/cuda-device/build-bridge.sh
mkdir -p "$dest"
install -m755 "$BRIDGE_DIR/target/release/libkrun.so" "$dest/libkrun.so.2"
install -m755 "$FW/runtime/lib64/libkrunfw.so.5" "$dest/../libkrunfw.so.5"
ln -s libkrunfw.so.5 "$dest/../libkrunfw.so"
ln -s ../libkrunfw.so.5 "$dest/libkrunfw.so.5"
ln -s libkrun.so.2 "$dest/libkrun.so"
ln -s libkrunfw.so.5 "$dest/libkrunfw.so"
install -m644 "$FW"/LICENSE-* "$dest/"
cd crates/smol-nvidia
install -m644 build-device.sh driver.sh prepare-installed.sh "$dest/"
musl-gcc -O2 -Wall -Wextra -Werror -static native/device-init.c -o "$dest/device-init"
# The broker sandbox allows glibc's polling syscalls. Other libcs use
# different syscalls, so keep the host broker on glibc even for static guests.
host_cc=(cc)
if [[ -n ${LINUX_GLIBC:-} ]]; then
    host_cc=(zig cc -target "x86_64-linux-gnu.$LINUX_GLIBC")
fi
# Runs inside the guest image, next to the driver library, which needs glibc too.
"${host_cc[@]}" -O2 -s -Wall -Wextra -Werror native/gpu-state.c -ldl -o "$dest/gpu-state"
for major in 570 620; do
    "${host_cc[@]}" -O2 -s -Wall -Wextra -Werror -DSMOLNV_SUPERVISED \
        -DSMOLNV_DRIVER_MAJOR="$major" native/broker.c -o "$dest/broker-$major"
done
