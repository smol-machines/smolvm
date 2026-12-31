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
source_gpu=${2:-$(nvidia-smi --query-gpu=uuid --format=csv,noheader)}
target_gpu=${3:-$source_gpu}
driver=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader)
if (( $# >= 3 )) && [[ $driver != 620.* || ${source_gpu,,} == "${target_gpu,,}" ]]; then
    echo "The two-card test requires distinct GPUs on R620" >&2
    exit 1
fi
# Publish each complete 16-byte CUDA UUID atomically before the guest reads it.
signal_uuid() {
    local uuid=${1#GPU-}
    [[ $1 == GPU-* && $uuid =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] ||
        { echo "Supply a full source GPU UUID on multi-GPU hosts" >&2; return 1; }
    uuid=${uuid//-/}
    for ((j=0;j<32;j+=2)); do printf '%b' "\\x${uuid:j:2}"; done > "$2.tmp"
    mv "$2.tmp" "$2"
}
common+=(--cuda --cuda-gpu "$source_gpu" --cuda-vram-limit-mib 2048)
machine run "${common[@]}" -- /bin/process-memory --two-gib
if [[ $driver == 620.* ]]; then
    cc -O2 -I"${CUDA_HOME:-/opt/cuda}/include" "$(dirname "$0")/checkpoint.c" \
        -lcuda -o "$root/bin/checkpoint"
    CUDA_VISIBLE_DEVICES="$source_gpu" timeout 45 "$root/bin/checkpoint"
    timeout 60 "$dist/smolvm" machine run "${common[@]}" -- /bin/checkpoint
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
    signal_uuid "$source_gpu" "$work/sync/source"
    machine run --cuda --cuda-gpu "$source_gpu" --cuda-vram-limit-mib 2048 -d --name "$name" --user 1000 \
        -e LD_LIBRARY_PATH=/lib --mem 2048 --cpus 2 -I "$work/guest.tar" \
        -v "$work/sync:/sync" -- /bin/checkpoint --pause
    wait_for_file live
    if machine pause --name "$name" >"$work/busy" 2>&1; then exit 1; fi
    grep -F 'virtual GPU busy' "$work/busy"
    touch "$work/sync/save"
    # Two fresh brokers can allocate identical generation IDs. The guest
    # must establish its memory channel again after each restore.
    for round in 1 2; do
        wait_for_file "idle$round"
        machine pause --name "$name"
        if machine resume --name "$name" >"$work/grant" 2>&1; then exit 1; fi
        grep -F 'with --cuda' "$work/grant"
        if machine resume --cuda --cuda-gpu GPU-invalid --name "$name" >"$work/missing" 2>&1; then exit 1; fi
        grep -F 'assigned NVIDIA GPU not found' "$work/missing"
        next=$target_gpu
        if [[ $round == 2 ]]; then next=$source_gpu; fi
        machine resume --cuda --cuda-gpu "$next" --name "$name"
        signal_uuid "$next" "$work/sync/resume$round"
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
