#!/usr/bin/env bash
# Dedicated test host only. Needs 24 GiB guest RAM and room for 4 GiB on the GPU.
set -euo pipefail
cd "$(dirname "$0")"
: "${CUDA_HOME:=/opt/cuda}"
work=$(mktemp -d)
trap 'find "$work" -depth -delete' EXIT
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" quota.c -lcuda -o "$work/quota"
if ! CUDA_TEST_MEMORY_MIB=20480 CUDA_TEST_DEVICE_GIB=6 \
    bash run.sh workload -v "$work:/probes:ro" -- /probes/quota --offload \
    >"$work/log" 2>&1 ||
    ! grep -qx 'Offload pin budget, retry and readback passed' "$work/log" ||
    ! awk -v min_pins=7 -f check-release.awk "$work/log"; then
    tail -60 "$work/log" >&2
    exit 1
fi
echo "Worker termination, offload pin budget, retry and readback passed"
if ! CUDA_TEST_MEMORY_MIB=24576 CUDA_TEST_DEVICE_GIB=6 \
    bash run.sh workload -v "$work:/probes:ro" -- /probes/quota --pin-cache \
    >"$work/cache.log" 2>&1 ||
    ! grep -qx 'Pinned cache quota and readback passed' "$work/cache.log" ||
    ! grep -q '^OS descriptor .* status=0 pages=1048577 ' "$work/cache.log" ||
    ! awk -f check-release.awk "$work/cache.log"; then
    tail -60 "$work/cache.log" >&2
    exit 1
fi
echo "Pinned cache quota and readback passed"

cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" pin-burst.c -lcuda -o "$work/pin-burst"
check_burst() {
    local backend=$1 log="$work/$1.log"
    shift
    if ! "$@" >"$log" 2>&1 ||
        ! grep -Eq '^pin_burst buffers=76 pages=963072 alloc_us=[1-9][0-9]*$' "$log" ||
        { [[ $backend == guest ]] && ! awk -v min_pins=76 -f check-release.awk "$log"; }; then
        tail -60 "$log" >&2
        exit 1
    fi
    printf '%s ' "$backend"
    grep '^pin_burst ' "$log"
}
if [[ -n ${REFERENCE_RUNNER:-} ]]; then
    check_burst nvproxy "$REFERENCE_RUNNER" "$work" pin-burst
fi
CUDA_TEST_MEMORY_MIB=20480 CUDA_TEST_DEVICE_GIB=6 CUDA_TEST_CPUS=4 \
    check_burst guest bash run.sh workload -v "$work:/probes:ro" -- /probes/pin-burst
