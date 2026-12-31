#!/usr/bin/env bash
# Compare distributed-lora.py jobs on a single GPU, after successful exits.
set -euo pipefail
if [[ $# != 6 && $# != 8 ]]; then
    echo "usage: $0 REF_LOG VM_LOG REF_DIR VM_DIR REF_RESUME_LOG VM_RESUME_LOG [BROKER_LOG RESUME_BROKER_LOG]" >&2
    exit 2
fi
cd_script=$(dirname "$0")
summary() {
    awk -v resume="$2" '
        BEGIN { step = resume ? 4 : 0 }
        function positive(v) { return v ~ /^[0-9]+([.][0-9]+)?$/ && v > 0 }
        /^ready_s=/ {
            fields = split($0, t, "=")
            if (fields != 2 || NF != 1 || !positive(t[2]) || ready || first) bad = 1
            ready = t[2]
        }
        /^first_step_s=/ {
            fields = split($0, t, "=")
            if (fields != 2 || NF != 1 || !positive(t[2]) || !ready || first || t[2] < ready) bad = 1
            first = t[2]
        }
        /^0 [0-9]+ / {
            if (!first || verified || $2 != ++step || NF != 4 || !positive($3) || !positive($4)) bad = 1
            print $2, $3
        }
        /^verified_s=/ {
            fields = split($0, t, "=")
            if (fields != 2 || NF != 1 || !positive(t[2]) || step != 8 || t[2] < first) bad = 1
            verified++
        }
        /^rank=0 world=1 resume=(True|False) median_ms=[0-9.]+$/ {
            split($4, t, "=")
            if (!positive(t[2]) || !verified || $3 != (resume ? "resume=True" : "resume=False")) bad = 1
            timings++
        }
        END { exit (bad || step != 8 || verified != 1 || timings != 1) }
    ' "$1"
}
baseline=$(summary "$1" 0)
guest=$(summary "$2" 0)
[[ $baseline == "$guest" ]] || { echo "Training losses differ" >&2; exit 1; }
expected=$(tail -4 <<<"$baseline")
for log in "$5" "$6"; do
    resumed=$(summary "$log" 1)
    [[ $resumed == "$expected" ]] || { echo "Restart losses differ" >&2; exit 1; }
done
for log in "$2" "$6"; do
    if grep -q 'nvmlSystemGetConfComputeSettings() failed' "$log"; then
        echo "NCCL could not read system settings" >&2
        exit 1
    fi
done
# The supervised CLI keeps host diagnostics separate from guest output.
for log in "${7:-$2}" "${8:-$6}"; do
    grep -q '^GPU self query matrix=0 count=2 status=0$' "$log"
    awk -f "$cd_script/check-release.awk" "$log"
done
for file in 4.pt 8.pt; do
    [[ -s "$3/$file" && -s "$4/$file" && ! "$3/$file" -ef "$4/$file" ]]
    cmp "$3/$file" "$4/$file"
done
echo "Matched all losses, checkpoints and resumed training"
grep -E '^(ready_s=|first_step_s=|rank=)' "$1" "$2" "$5" "$6"
