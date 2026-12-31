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
# The driver's connections to an exited VM must not fail the machine.
cc -O2 -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/outlive.c" -lcuda -o "$root/bin/outlive"
machine run "${common[@]}" -- /bin/outlive | grep -Fx 'left a GPU process running'
if [[ $(nvidia-smi --query-gpu=driver_version --format=csv,noheader) == 620.* ]]; then
    cc -O2 -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/checkpoint.c" \
        -lcuda -o "$root/bin/checkpoint"
    timeout 45 "$root/bin/checkpoint"
    timeout 60 "$dist/smolvm" machine run "${common[@]}" -- /bin/checkpoint
    # Programs linked at a fixed address occupy part of CUDA's usual range.
    cc -O2 -no-pie -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/checkpoint.c" \
        -lcuda -o "$root/bin/checkpoint-fixed"
    timeout 60 "$dist/smolvm" machine run "${common[@]}" -- /bin/checkpoint-fixed
    # Resume needs an archive for the image layers and a fresh GPU grant.
    mkdir "$work/sync" "$work/archive"
    tar -C "$root" -cf "$work/archive/layer.tar" .
    digest=$(sha256sum "$work/archive/layer.tar")
    printf '{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}\n' "${digest%% *}" > "$work/archive/config.json"
    echo '[{"Config":"config.json","RepoTags":["checkpoint:latest"],"Layers":["layer.tar"]}]' > "$work/archive/manifest.json"
    tar -C "$work/archive" -cf "$work/guest.tar" manifest.json config.json layer.tar
    wait_for_file() {
        for ((i=0; i<300; i++)); do
            [[ -e "$work/sync/$1" ]] && return 0
            sleep 0.1
        done
        echo "CUDA guest timed out waiting for $1" >&2
        return 1
    }
    started=1
    machine run --cuda --cuda-vram-limit-mib 2048 -d --name "$name" --user 1000 \
        -e LD_LIBRARY_PATH=/lib --mem 2048 --cpus 2 -I "$work/guest.tar" \
        -v "$work/sync:/sync" -- /bin/checkpoint --pause
    wait_for_file live
    # The command moves live GPU memory out and back by itself.
    machine pause --name "$name"
    machine resume --cuda --name "$name"
    touch "$work/sync/save"
    # Two fresh brokers can allocate identical generation IDs. The guest
    # must establish its memory channel again after each restore. These
    # pauses find a process that saved itself, and must leave it saved.
    for round in 1 2; do
        wait_for_file "idle$round"
        machine pause --name "$name"
        if machine resume --name "$name" >"$work/grant" 2>&1; then exit 1; fi
        grep -F 'with --cuda' "$work/grant"
        machine resume --cuda --name "$name"
        touch "$work/sync/resume$round"
    done
    wait_for_file pass
    touch "$work/sync/done"
    machine delete -f --name "$name"
    unset started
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
