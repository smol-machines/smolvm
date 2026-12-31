#!/usr/bin/env bash
# Compare Qwen output after three vLLM level-2 sleep and wake cycles.
set -euo pipefail
export LC_ALL=C
if [[ $# != 3 ]]; then
    echo "usage: $0 NVPROXY_LOG GUEST_LOG BROKER_LOG" >&2
    exit 2
fi

summary() {
    awk '
        function duration(v) { return v ~ /^[0-9]+([.][0-9]+)?$/ && v + 0 > 0 }
        /^reference / {
            if (refs++ || cycles || NF != 129) bad = 1
            print
        }
        /CuMemAllocator: sleep freed / {
            if (!refs || discarded++ != cycles ||
                !/of which 0[.]00 GiB is backed up in CPU/) bad = 1
        }
        /Sleep mode freed / {
            split($0, fields, "Sleep mode freed ")
            if (fields[2] + 0 < 7 || sleeps++ != cycles || discarded != sleeps) bad = 1
        }
        /^cycle / {
            if (NF != 8 || $2 != cycles || sleeps != cycles + 1 ||
                $3 != "sleep_ms" || $5 != "reload_ms" || $7 != "cache_ms" ||
                !duration($4) || !duration($6) || !duration($8)) bad = 1
            cycles++
        }
        END { exit (bad || refs != 1 || cycles != 3 || sleeps != 3 || discarded != 3) }
    ' "$1"
}

ref=$(summary "$1") || { echo "Invalid nvproxy reload run" >&2; exit 1; }
guest=$(summary "$2") || { echo "Invalid guest reload run" >&2; exit 1; }
[[ $ref == "$guest" ]] || { echo "Generated tokens differ" >&2; exit 1; }
awk -f "$(dirname "$0")/check-release.awk" "$3"
echo "Matched 128 tokens before and after three weight reloads"
