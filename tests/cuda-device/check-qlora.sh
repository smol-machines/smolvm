#!/usr/bin/env bash
# Two successful uninterrupted qlora.py jobs with the same model and corpus.
set -euo pipefail
async=0
paged=0
case ${1:-} in
    --async) async=1; shift ;;
    --paged) paged=1; shift ;;
esac
if [[ $# != 4 && $# != 5 ]]; then
    echo "usage: $0 [--async|--paged] NVPROXY_LOG GUEST_LOG NVPROXY_OUTPUT GUEST_OUTPUT [BROKER_LOG]" >&2
    exit 2
fi

broker=${5:-$2}
summary() {
    awk -v paged="$paged" '
        /^layers [1-9][0-9]* trainable [1-9][0-9]* load_s [0-9]+([.][0-9]+)?$/ {
            print $1, $2, $3, $4
            layers++
        }
        /^step / {
            if ($2 != ++steps || $3 != "loss" || $4 !~ /^[0-9]+([.][0-9]+)?$/ ||
                $5 != "ms" || $6 !~ /^[0-9]+([.][0-9]+)?$/ || $6 <= 0 || NF != 6) bad = 1
            print $2, $4
        }
        /^paged_parameters [0-9]+$/ {
            if (($2 > 0) != paged) bad = 1
            print
            parameters++
        }
        /^warm_step_ms [0-9]+([.][0-9]+)? peak_allocated_mib [1-9][0-9]*$/ { if ($2 <= 0) bad = 1; timings++ }
        END { exit (bad || layers != 1 || steps != 8 || parameters != 1 || timings != 1) }
    ' "$1"
}
reference=$(summary "$1") || { echo "Incomplete nvproxy training" >&2; exit 1; }
guest=$(summary "$2") || { echo "Incomplete guest training" >&2; exit 1; }
if [[ $guest != "$reference" ]]; then
    echo "Model parameters or training losses differ" >&2
    exit 1
fi
# cudaMallocAsync backs large tensors with multiple small pool mappings.
if (( !async )); then
    awk '/^local allocation slot=[0-9]+ bytes=[0-9]+ status=0$/ {
        split($4, size, "=")
        if (size[2] > 536870912) large = 1
    } END { exit !large }' "$broker" || { echo "Large allocation missing" >&2; exit 1; }
fi
awk -v require_pool="$async" -v require_migration="$paged" \
    -f "$(dirname "$0")/check-release.awk" "$broker"
for file in step4.pt step8.pt adapter/adapter_model.safetensors; do
    [[ -s "$3/$file" && -s "$4/$file" ]] || { echo "Missing $file" >&2; exit 1; }
    [[ ! "$3/$file" -ef "$4/$file" ]] || { echo "Shared output $file" >&2; exit 1; }
    cmp "$3/$file" "$4/$file"
done
echo "Matched eight losses, both checkpoints and the exported adapter"
grep '^warm_step_ms ' "$1" "$2"
