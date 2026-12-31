#!/usr/bin/env bash
# Protocol and broker tests for Linux x86-64 builders without KVM or a GPU.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -sm) == 'Linux x86_64' ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
native=../../crates/smol-nvidia/native
flags=(-std=gnu11 -O2 -Wall -Wextra -Werror -I"$native")
cc "${flags[@]}" -DSMOLNV_SUPERVISED "$native/broker.c" -o "$work/broker"
for probe in check-tags check-binding; do
    cc "${flags[@]}" "$probe.c" -o "$work/$probe"
    "$work/$probe"
done
for driver in 570 620; do
    cc "${flags[@]}" -DSMOLNV_DRIVER_MAJOR="$driver" check-uvm.c -Wl,--wrap=ioctl -o "$work/check-uvm"
    "$work/check-uvm"
done

# Driver discovery should work on multiarch hosts without an override.
(
    source ../../crates/smol-nvidia/driver.sh
    mkdir "$work/multiarch"
    touch "$work/multiarch/libcuda.so.570.148.08" "$work/libcuda.so.620.85.02"
    ln -s libcuda.so.570.148.08 "$work/multiarch/libcuda.so.1"
    ldconfig() {
        printf '%s\n' "libcuda.so.1 (libc6) => /unused/libcuda.so.1" \
            "libcuda.so.1 (libc6,x86-64) => $work/multiarch/libcuda.so.1"
    }
    unset NVIDIA_DRIVER
    resolve_nvidia_driver
    [[ $NVIDIA_DRIVER_VERSION == 570.148.08 && $NVIDIA_DRIVER_MAJOR == 570 ]]
    NVIDIA_DRIVER="$work/libcuda.so.620.85.02"
    resolve_nvidia_driver
    [[ $NVIDIA_DRIVER_VERSION == 620.85.02 && $NVIDIA_DRIVER_MAJOR == 620 ]]
    for name in libcuda.so libcuda.so.1 libcuda.so.580.1 other.so.620.85.02; do
        NVIDIA_DRIVER="$work/$name"
        touch "$NVIDIA_DRIVER"
        if resolve_nvidia_driver 2>/dev/null; then
            echo "invalid or unsupported driver accepted: $name" >&2
            exit 1
        fi
    done
)
