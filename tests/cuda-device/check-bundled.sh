#!/usr/bin/env bash
# Verify the Linux distribution from a clean cache on a single-GPU KVM host.
set -euo pipefail
dist=$(realpath "${1:?path to unpacked Linux x86-64 package}")
[[ "$dist/lib/libkrunfw.so.5" -ef "$dist/lib/nvidia/libkrunfw.so.5" ]]
unset SMOLVM_CUDA_DEVICE_DIR SMOLVM_LIB_DIR SMOLVM_AGENT_ROOTFS SMOLVM_BOOT_BINARY LD_LIBRARY_PATH NVIDIA_DRIVER
work=$(mktemp -d)
export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
machine() { "$dist/smolvm" machine "$@"; }
name="bundled-gpu-$$"
cleanup() {
    if [[ -n ${started:-} ]]; then machine delete -f --name "$name"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
root=$work/image
mkdir -p "$root"/{bin,lib64,lib,dev,etc,tmp,proc,run,sys,root,opt}
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
for lib in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1; do
    cp -L "$(cc -print-file-name="$lib")" "$root/lib/"
done
cc -O2 -x c - -o "$root/bin/cpu" <<'C'
#include <stdio.h>
#include <string.h>
int main(void) {
    FILE *f = fopen("/proc/devices", "r");
    if (!f) return 1;
    char line[256];
    while (fgets(line, sizeof(line), f))
        if (strstr(line, "smol-nv") || strstr(line, "smol-uvm")) return 2;
    return ferror(f);
}
C
common=(--user 1000 -e LD_LIBRARY_PATH=/lib --mem 2048 --cpus 2 -I "$root")
machine run "${common[@]}" -- /bin/cpu
[[ ! -e "$XDG_DATA_HOME/smolvm/nvidia" ]]
cc -O2 -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/process-memory.c" \
    -lcuda -l:libnvidia-ml.so.1 -o "$root/bin/process-memory"
common+=(--cuda --cuda-vram-limit-mib 2048)
machine run "${common[@]}" -- /bin/process-memory --two-gib
if [[ $(nvidia-smi --query-gpu=driver_version --format=csv,noheader) == 620.* ]]; then
    cc -O2 -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/checkpoint.c" \
        -lcuda -o "$root/bin/checkpoint"
    timeout 45 "$root/bin/checkpoint"
    timeout 60 "$dist/smolvm" machine run "${common[@]}" -- /bin/checkpoint
fi
started=1
machine run "${common[@]}" -d --name "$name" -- /bin/process-memory --hold
for phase in fresh restarted; do
    if [[ $phase == restarted ]]; then
        machine stop --name "$name"
        machine start --name "$name"
    fi
    machine exec --name "$name" -- /bin/process-memory --with-worker | grep -Fx 'process memory passed'
done
