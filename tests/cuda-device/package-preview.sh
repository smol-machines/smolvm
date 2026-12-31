#!/usr/bin/env bash
# Assemble a Linux x86-64 preview from clean build outputs.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${SMOLVM:?path to the release CLI}" "${AGENT_BINARY:?path to the musl agent}"
: "${SMOLVM_AGENT_ROOTFS:?clean base rootfs}" "${SMOLVM_LIB_DIR:?matching runtime}"
out=${1:?new absolute output directory}
[[ $out == /* && $(uname -sm) == 'Linux x86_64' && $EUID -ne 0 ]]
mkdir -m 700 -- "$out"
mkdir "$out"/{bin,lib,agent-rootfs}
install -m 755 "$SMOLVM" "$out/bin/smolvm"
# A stock 1.46.x base still carries the retired CUDA RPC runner and shims.
tar -C "$SMOLVM_AGENT_ROOTFS" --exclude=./usr/local/lib/smolvm-cuda \
    --exclude=./usr/local/bin/smolvm-cuda-run -cf - . | tar -C "$out/agent-rootfs" -xf -
rm -f "$out/agent-rootfs/usr/local/bin/smolvm-agent" "$out/agent-rootfs/sbin/init"
install -m 755 "$AGENT_BINARY" "$out/agent-rootfs/usr/local/bin/smolvm-agent"
ln -s /usr/local/bin/smolvm-agent "$out/agent-rootfs/sbin/init"
install -m 755 "$SMOLVM_LIB_DIR/libkrun.so" "$out/lib/libkrun.so.2"
install -m 755 "$SMOLVM_LIB_DIR/libkrunfw.so.5" "$out/lib/"
ln -s libkrun.so.2 "$out/lib/libkrun.so"
ln -s libkrunfw.so.5 "$out/lib/libkrunfw.so"
cp LICENSE "$out/"
cp tests/cuda-device/preview.md "$out/README.md"
install -m 755 tests/cuda-device/check-preview.sh "$out/check-gpu"
(
    cd crates/smol-nvidia
    cp driver.sh build-device.sh "$out/lib/"
    musl-gcc -O2 -Wall -Wextra -Werror -static native/device-init.c -o "$out/lib/device-init"
    for major in 570 620; do
        cc -O2 -Wall -Wextra -Werror -DSMOLNV_SUPERVISED -DSMOLNV_DRIVER_MAJOR="$major" \
            native/broker.c -o "$out/lib/broker-$major"
    done
)
cat >"$out/prepare-gpu" <<'PREP'
#!/usr/bin/env bash
set -euo pipefail
base=$(dirname "$(realpath "$0")")
if (( EUID == 0 )) || [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo 'Use an unprivileged account with read and write access to /dev/kvm.' >&2
    exit 1
fi
if [[ -e $base/device ]]; then
    echo 'Device already prepared. For a driver upgrade, stop GPU VMs and move the device directory aside first.' >&2
    exit 1
fi
exec bash "$base/lib/build-device.sh" "$base/device" "$@"
PREP
cat >"$out/smolvm" <<'RUN'
#!/usr/bin/env bash
set -euo pipefail
base=$(dirname "$(realpath "$0")")
export SMOLVM_LIB_DIR="$base/lib" SMOLVM_AGENT_ROOTFS="$base/agent-rootfs"
export SMOLVM_CUDA_DEVICE_DIR="$base/device"
export XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/smolvm-nvidia-preview"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/smolvm-nvidia-preview"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}/smolvm-nvidia-preview"
exec "$base/bin/smolvm" "$@"
RUN
chmod 755 "$out/prepare-gpu" "$out/smolvm"
