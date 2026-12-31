#!/usr/bin/env bash
# Compare completed MiniLM runs, including the broker's teardown records.
set -euo pipefail
export LC_ALL=C
if [[ $# != 2 && $# != 3 ]]; then
    echo "usage: $0 NVPROXY_LOG GUEST_LOG [PRESSURE_VM_LOG]" >&2
    exit 2
fi
summary() {
    awk -v backend="$2" '
        function duration(v) { return v ~ /^[0-9]+([.][0-9]+)?$/ && v + 0 > 0 }
        /^digest / {
            if (length($2) != 64 || $2 !~ /^[0-9a-f]+$/ || digests++ || batches) bad = 1
            print $2
        }
        /^served / {
            phase = batches == 0 ? "alone" : batches == 17 ? "recovered" : \
                batches % 2 ? "loaded" : batches % 4 == 2 ? "killed" : "released"
            if (!digests || $2 != phase || $3 != 64 || $4 != "median_ms" ||
                $6 != "max_ms" || NF != 7 || !duration($5) || !duration($7) ||
                $7 + 0 < $5 + 0) bad = 1
            if (phase == "killed" || phase == "released") {
                median[phase] += $5
                slowest[phase] += $7
                if ($7 + 0 > worst[phase]) worst[phase] = $7 + 0
            }
            batches++
        }
        /^observed_exit_ms / {
            # A slow worker can exit after its 64-request phase ends.
            if (NF != 2 || !duration($2) ||
                (batches != 2 * exits + 2 && batches != 2 * exits + 3)) bad = 1
            total[exits++ % 2 ? "released" : "killed"] += $2
        }
        /^worker recovery passed$/ { if (batches != 18) bad = 1; complete++ }
        END {
            if (bad || digests != 1 || exits != 8 || batches != 18 || complete != 1) exit 1
            for (i = 0; i < 2; i++) {
                p = i ? "released" : "killed"
                printf "%-9s %-9s %14.2f %14.2f %14.2f %14.2f\n", backend, p,
                    median[p]/4, slowest[p]/4, worst[p], total[p]/4
            }
        }
    ' "$1"
}
ref=$(summary "$1" nvproxy) || { echo "Incomplete nvproxy run" >&2; exit 1; }
guest=$(summary "$2" guest) || { echo "Incomplete guest run" >&2; exit 1; }
[[ ${ref:0:64} == "${guest:0:64}" ]] || { echo "MiniLM outputs differ" >&2; exit 1; }
[[ $(grep -Ec '^managed bytes=1073741824 window=[1-9][0-9]*$' "${3:-$2}") == 8 ]]
if [[ $# == 3 ]]; then
    # Leases and guest addresses are local to each broker.
    if grep -q '^managed bytes=1073741824 ' "$2" || grep -q '^digest ' "$3"; then
        echo 'Expected separate inference and pressure logs' >&2
        exit 1
    fi
    awk -f "$(dirname "$0")/check-release.awk" "$3"
fi
awk -f "$(dirname "$0")/check-release.awk" "$2"
echo "Matched MiniLM output over 1,152 batches and eight worker exits"
printf '%-9s %-9s %14s %14s %14s %14s\n' backend phase mean_median_ms mean_max_ms worst_ms mean_exit_ms
printf '%s\n' "${ref:65}" "${guest:65}"
