#!/usr/bin/env bash
# Validate successful batched-generation.py runs with the same vLLM version.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: $0 NVPROXY_LOG GUEST_LOG" >&2
    exit 2
fi

summary() {
    awk '
        /^device NVIDIA / { device = $0 }
        /Using AttentionBackendEnum.TRITON_ATTN backend/ { triton = 1 }
        /Cudagraph is disabled under eager mode/ { eager = 1 }
        /Graph capturing finished/ { graphs = 1 }
        /^load_s [0-9.]+$/ { loads++ }
        /^first_ms [0-9.]+ median_ms [0-9.]+$/ { timings++ }
        /^ids / {
            ids++
            if ($0 !~ /^ids \[\[.*\]\]$/) exit 1
            if (split(substr($0, 7, length($0)-8), rows, /\], \[/) != 4) exit 1
            for (r in rows) {
                if (split(rows[r], tokens, /, /) != 16) exit 1
                for (t in tokens) if (tokens[t] !~ /^[0-9]+$/) exit 1
            }
            print
        }
        END {
            if (!device || !triton || eager + graphs != 1 ||
                ids != 1 || timings != 1 || loads != 1) exit 1
            print device, graphs ? "compiled" : "eager"
        }
    ' "$1"
}
reference=$(summary "$1") || { echo "Incomplete nvproxy result" >&2; exit 1; }
guest=$(summary "$2") || { echo "Incomplete guest result" >&2; exit 1; }
if [[ $guest != "$reference" ]]; then
    echo "Device, execution mode or output tokens differ" >&2
    exit 1
fi
awk -f "$(dirname "$0")/check-release.awk" "$2" || { echo "Guest cleanup or notification check failed" >&2; exit 1; }
echo "Matched 64 tokens per batch"
printf 'nvproxy '
grep -E "^load_s |^first_ms " "$1"
printf 'guest '
grep -E "^load_s |^first_ms " "$2"
