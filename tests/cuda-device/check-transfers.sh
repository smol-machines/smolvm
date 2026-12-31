#!/usr/bin/env bash
# Compare the first transfer and a sustained series from the same idle link state.
set -euo pipefail
cd "$(dirname "$0")"
: "${REFERENCE_RUNNER:?Set REFERENCE_RUNNER to the nvproxy probe runner}"
: "${CUDA_HOME:=/opt/cuda}"
work=$(mktemp -d)
cleanup() {
    if [[ -n ${sampler:-} ]]; then
        kill "$sampler" 2>/dev/null || true
        wait "$sampler" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
devices=(/sys/bus/pci/drivers/nvidia/????:??:??.?/current_link_speed)
[[ ${#devices[@]} == 1 && -r ${devices[0]} ]] || {
    echo "Expected one NVIDIA PCI device with readable link speed" >&2
    exit 1
}
cc -O2 -Wall -Wextra -Werror -DSUSTAINED -I"$CUDA_HOME/include" pinned.c -lcuda -o "$work/bulk"

for backend in native nvproxy guest; do
    # Never change host clocks or force a link state. Skip the comparison
    # if the card won't idle at the requested speed within 40 seconds.
    deadline=$((SECONDS + 40))
    while true; do
        read -r rate _ <"${devices[0]}"
        [[ $rate == "${IDLE_GT:-2.5}" ]] && break
        if ((SECONDS >= deadline)); then
            echo "$backend link still at $rate GT/s, cannot compare idle starts" >&2
            exit 1
        fi
        sleep 1
    done
    log="$work/$backend.log"
    (while read -r rate _ <"${devices[0]}"; do
        echo "$rate"
        sleep .02
    done) >"$work/rates" &
    sampler=$!
    case "$backend" in
        native) run=("$work/bulk") ;;
        nvproxy) run=("$REFERENCE_RUNNER" "$work" bulk) ;;
        guest) run=(bash run.sh workload -v "$work:/probes:ro" -- /probes/bulk) ;;
    esac
    if ! "${run[@]}" >"$log" 2>&1 || ! grep -qx 'pinned transfers passed' "$log"; then
        tail -30 "$log" >&2
        exit 1
    fi
    kill "$sampler"
    wait "$sampler" || true
    unset sampler
    if [[ $backend == guest ]]; then
        awk -f check-release.awk "$log"
    fi
    printf '%s link GT/s' "$backend"
    awk '$1 != prev {printf " %s", $1; prev=$1} END {if (!NR) exit 1}' "$work/rates"
    echo
    awk '/^pinned (alloc|register) / {
        split($5,u,"="); split($6,d,"=")
        if (n++ == 0) printf "first upload %.2f ms download %.2f ms\n",u[2],d[2]
        if (n > 16) {up += u[2]; down += d[2]}
    } END {
        if (n != 32 || !up || !down) exit 1
        printf "last 16 mean upload %.2f ms download %.2f ms\n",up/16,down/16
    }' "$log"
done
