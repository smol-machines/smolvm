#!/usr/bin/env bash
# Compare two completed runs with the same MiniLM model and allocator.
set -euo pipefail
offload=0
if [[ ${1:-} == --offload ]]; then
    offload=1
    shift
fi
if [[ $# != 2 || $1 -ef $2 ]]; then
    echo "usage: $0 [--offload] NVPROXY_LOG GUEST_LOG" >&2
    exit 2
fi
awk -v offload="$offload" '
    BEGIN {
        n = split(offload ? "1x32 16x128 32x384" : "1x32 16x128 128x512 4x32 32x384 8x256", shapes)
        split(offload ? "resident offloaded" : "eager graph", modes)
    }
    /^allocator / {
        if (NF != 2 || ++headers[FILENAME] != 1) exit 1
        if (NR == FNR) allocator = $2
        else if (allocator != $2) exit 1
    }
    /^digest / {
        shape = $2 "x" $3
        if (NF != 5 || $4 !~ /^[01]$/ || length($5) != 64 || $5 ~ /[^0-9a-f]/ ||
            digest[FILENAME,shape,$4] != "") exit 1
        digest[FILENAME,shape,$4] = $5
    }
    /^median_ms / {
        shape = $2 "x" $3
        if (NF != 5 || ($4 != modes[1] && $4 != modes[2]) || $5 !~ /^[0-9]+[.][0-9]+$/ ||
            $5 <= 0 || latency[FILENAME,shape,$4] != "") exit 1
        latency[FILENAME,shape,$4] = $5
    }
    /^allocation refused$/ { refusals[FILENAME]++ }
    /^allocated_bytes / {
        if (NF != 3 || $3 !~ /^[0-9]+$/ || ++counts[FILENAME,$2] != 1) exit 1
        bytes[FILENAME,$2] = $3 + 0
    }
    /^offload inference passed$/ && offload { passed[FILENAME]++ }
    /^batched inference passed$/ && !offload { passed[FILENAME]++ }
    END {
        for (f=1; f<=2; f++) {
            file = ARGV[f]
            if (passed[file] != 1) exit 1
            if (offload) {
                if (!counts[file,"resident"] || !counts[file,"offloaded"] ||
                    bytes[file,"resident"] <= bytes[file,"offloaded"]) exit 1
            } else if (headers[file] != 1 || refusals[file] != 1) exit 1
        }
        for (i=1; i<=n; i++) {
            shape = shapes[i]
            if (digest[ARGV[1],shape,0] == digest[ARGV[1],shape,1]) exit 1
            for (j=0; j<=1; j++) {
                if (!length(digest[ARGV[1],shape,j]) ||
                    digest[ARGV[1],shape,j] != digest[ARGV[2],shape,j]) exit 1
                mode = modes[j+1]
                a = latency[ARGV[1],shape,mode]
                b = latency[ARGV[2],shape,mode]
                if (!a || !b) exit 1
                print shape, mode, "nvproxy_ms", a, "guest_ms", b
            }
        }
    }
' "$1" "$2"
