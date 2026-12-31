#!/usr/bin/env bash
# Optional networked check on a dedicated Linux x86-64 GPU host.
set -euo pipefail
cd "$(dirname "$0")"
: "${SMOLVM:?set the absolute path to the device build}"
: "${SMOLVM_LIB_DIR:?set the path to the matching runtime}"
: "${SMOLVM_CUDA_DEVICE_DIR:?set the matching driver bundle}"
: "${CUDA_HOME:=/opt/cuda}"
state=$(mktemp -d /tmp/smolnv-deep-registry-state-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX)
name=
cleanup() {
    if [[ -n ${name:-} ]]; then
        machine delete -f --name "$name" || return 1
    fi
    rm -rf -- "$state"
}
trap cleanup EXIT
mkdir -p "$state/probes"
export XDG_CONFIG_HOME="$state/config" XDG_DATA_HOME="$state/data" XDG_CACHE_HOME="$state/cache"
cc -O2 -I"$CUDA_HOME/include" process-memory.c -lcuda -l:libnvidia-ml.so.1 -o "$state/probes/test"
# Exercise a real kernel and graph through the public CLI on each cold boot.
nvcc -O2 -arch="${CUDA_ARCH:-native}" --cudart=static toolkit/square.cu -o "$state/probes/square"
image=nvidia/cuda@sha256:e711c99333fdfe8ae1e677b4972be6c5021f0128a1d31f775c7e58d88921b6a9
machine(){ "$SMOLVM" machine "$@"; }
run(){ machine run --cuda --user 1000 -e EXPECTED_UID=1000 --cuda-vram-limit-mib 2048 --mem 3072 --cpus 2 -v "$state/probes:/probes:ro" -I "$image" "$@"; }
run --oci-cache -- /bin/sh -ec 'test "$CUDA_VERSION" = 12.8.1; nvidia-smi -L; /probes/test --two-gib'
name=nv-registry-$$
run -d --name "$name" -- /bin/sleep 300
machine exec --name "$name" -- /probes/test --two-gib
machine exec --name "$name" -- /probes/square | tr -d "\r" | grep -Fx PASS
machine stop --name "$name"
machine start --name "$name"
machine exec --name "$name" -- /probes/test --two-gib
machine exec --name "$name" -- /probes/square | tr -d "\r" | grep -Fx PASS
