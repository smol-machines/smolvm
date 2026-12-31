#!/usr/bin/env bash
# Same cubin, launch counts and result check on every backend.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if [[ -n ${AFFINE_CUBIN:-} ]]; then
    cp "$AFFINE_CUBIN" "$work/affine.cubin"
else
    nvcc -arch="${CUDA_ARCH:-native}" --cubin affine.cu -o "$work/affine.cubin"
fi
export AFFINE_CUBIN="$work/affine.cubin"
(cd "$work" && xxd -i affine.cubin >affine.h)
cc -Wall -Wextra -Werror -DCHECK_CONTEXT -DCHECK_COMPUTE -I"$work" -I../../crates/smol-nvidia/native guest.c -o "$work/affine" -ldl

check_run() {
    local backend=$1 log="$work/$round-$1.log"
    shift
    if ! "$@" >"$log" 2>&1 ||
        ! grep -Eq 'kernel_ns_per_launch .* paced_sync=[1-9][0-9]*' "$log" ||
        ! grep -q 'affine: 65536 values verified' "$log" ||
        ! grep -q 'context sync=0 clear=0 release=0' "$log"; then
        cat "$log" >&2
        exit 1
    fi
    if [[ $backend == guest ]] && ! awk -v require_direct=1 -f check-release.awk "$log"; then
        cat "$log" >&2
        exit 1
    fi
    if [[ $backend == eventfd ]] && ! awk -v require_counter=1 -f check-release.awk "$log"; then
        cat "$log" >&2
        exit 1
    fi
    printf '%s ' "$backend"
    grep -o 'kernel_ns_per_launch .*' "$log"
    grep -Eo '(batch_sweep|same_stream) .*' "$log" | sed "s/^/$backend /"
}
for round in {1..5}; do
    for offset in 0 1 2; do
        case $(((round + offset) % 3)) in
            0) check_run native "$work/affine" ;;
            1) if [[ -n ${REFERENCE_RUNNER:-} ]]; then
                   check_run nvproxy "$REFERENCE_RUNNER" "$work" affine
               fi ;;
            2) check_run guest bash run.sh compute ;;
        esac
    done
done
check_run eventfd bash run.sh compute-eventfd
