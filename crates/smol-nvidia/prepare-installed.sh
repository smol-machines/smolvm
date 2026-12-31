#!/usr/bin/env bash
# Called only for an explicit GPU run or restart. The guest receives a
# read-only copy of driver files, never a mount of the host library tree.
set -euo pipefail
umask 077
cache=${1:?missing GPU cache path}
[[ $cache == /* && $EUID != 0 ]] || {
    echo "GPU VMs require an unprivileged account and an absolute data directory" >&2
    exit 1
}
cd "$(dirname "$0")"
source ./driver.sh
resolve_nvidia_driver
# Never reuse a broker across incompatible builds. The versioned directory
# stays immutable while a running VM has its guest subtree mounted.
key=$(sha256sum device-init gpu-state "broker-$NVIDIA_DRIVER_MAJOR" build-device.sh | sha256sum)
key="$NVIDIA_DRIVER_VERSION-${key%% *}"
mkdir -p -- "$cache"
if [[ ! -d $cache/$key ]]; then
    tmp=$(mktemp -d "$cache/.prepare.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    NVIDIA_DRIVER="$NVIDIA_DRIVER" bash ./build-device.sh "$tmp/device" >&2
    # Concurrent first boots may both stage. Publish only complete bundles.
    mv -T -- "$tmp/device" "$cache/$key" 2>/dev/null || [[ -d $cache/$key ]]
fi
printf '%s\n' "$key"
