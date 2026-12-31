#!/usr/bin/env bash
# For trusted local workloads. Never package the host driver libraries for distribution.
set -euo pipefail
umask 077
bundle=${1:?supply a new directory outside the source tree}
if (( $# > 2 )) || { (( $# == 2 )) && ! [[ $2 =~ ^GPU-[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]; }; then
    echo "usage: bash build-device.sh DIRECTORY [GPU-uuid]" >&2
    exit 1
fi
mkdir -m 700 -- "$bundle"
bundle=$(realpath "$bundle")
trap 'rm -rf -- "$bundle"' EXIT
cd "$(dirname "$0")"
mkdir "$bundle/guest"
source ./driver.sh
resolve_nvidia_driver
driver=$NVIDIA_DRIVER
dir=$(dirname "$driver")
version=$NVIDIA_DRIVER_VERSION
if [[ -d native ]]; then
    musl-gcc -O2 -Wall -Wextra -Werror -static native/device-init.c -o "$bundle/guest/init"
    cc -O2 -Wall -Wextra -Werror native/gpu-state.c -ldl -o "$bundle/guest/gpu-state"
    cc -O2 -Wall -Wextra -Werror -DSMOLNV_SUPERVISED \
        -DSMOLNV_DRIVER_MAJOR="$NVIDIA_DRIVER_MAJOR" native/broker.c -o "$bundle/broker"
else
    # The release includes both supported broker builds, never NVIDIA libraries.
    install -m 755 device-init "$bundle/guest/init"
    install -m 755 gpu-state "$bundle/guest/"
    install -m 700 "broker-$NVIDIA_DRIVER_MAJOR" "$bundle/broker"
fi
printf '%s\n' "$version" > "$bundle/driver-version"
if (( $# == 2 )); then
    printf '%s\n' "$2" > "$bundle/gpu-uuid"
fi
cp -L "$driver" "$bundle/guest/libcuda.so.1"
cp -L "$dir/libnvidia-ml.so.$version" "$dir/libnvidia-ptxjitcompiler.so.$version" "$bundle/guest/"
# The 570 driver ships no separate GPU compiler. Keep requiring the
# matching compiler on newer installations that split it out.
compiler="$dir/libnvidia-gpucomp.so.$version"
if [[ -e $compiler || $NVIDIA_DRIVER_MAJOR != 570 ]]; then
    cp -L "$compiler" "$bundle/guest/"
fi
mv "$bundle/guest/libnvidia-ml.so.$version" "$bundle/guest/libnvidia-ml.so.1"
mv "$bundle/guest/libnvidia-ptxjitcompiler.so.$version" "$bundle/guest/libnvidia-ptxjitcompiler.so.1"
# Link JIT extensions against the same driver that the guest loads at runtime.
ln -s libcuda.so.1 "$bundle/guest/libcuda.so"
ln -s libnvidia-ml.so.1 "$bundle/guest/libnvidia-ml.so"
cp -L "$(command -v nvidia-smi)" "$bundle/guest/"
# The outer directory stays private to the host operator. Only this
# read-only subtree is shared with the guest, including non-root workloads.
chmod 755 "$bundle/guest" "$bundle/guest/"{init,gpu-state,nvidia-smi}
chmod 644 "$bundle/guest/"*.so.*
trap - EXIT
