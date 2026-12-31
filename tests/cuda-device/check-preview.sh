#!/usr/bin/env bash
# Smoke-test the packaged VM without contacting an image registry.
set -euo pipefail
base=$(dirname "$(realpath "$0")")
if [[ ! -x "$base/device/guest/init" ]]; then
    echo 'Run ./prepare-gpu first.' >&2
    exit 1
fi
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root"/{bin,lib,lib64,dev,etc,tmp,proc,run,sys,root,opt}
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
cache=$(ldconfig -p)
for lib in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1; do
    path=$(awk -v lib="$lib" '$1 == lib && /x86-64/ {print $NF; exit}' <<<"$cache")
    [[ -f $path ]] || { echo "Missing host library $lib" >&2; exit 1; }
    cp -L "$path" "$root/lib/$lib"
done
"$base/smolvm" machine run --cuda --cuda-vram-limit-mib 2048 --mem 2048 --cpus 2 \
    --user 1000 -e LD_LIBRARY_PATH=/lib -I "$root" -- /opt/smolvm-nvidia/nvidia-smi -L
