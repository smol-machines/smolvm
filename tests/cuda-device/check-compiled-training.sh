#!/usr/bin/env bash
# Compare stdout from two successful compiled-training.py runs.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: $0 NVPROXY_LOG GUEST_LOG" >&2
    exit 2
fi
awk '
    BEGIN { split("1 11 111 211 311 411", steps) }
    /^training / {
        if (++headers[FILENAME] != 1 || NF < 3) exit 1
        if (NR == FNR) header = $0
        else if ($0 != header) exit 1
    }
    /^step / {
        i = ++count[FILENAME]
        if (!headers[FILENAME] || i > 6 || NF != 6 || $2 != steps[i] ||
            $3 != "loss" || $4 !~ /^[0-9]+[.][0-9]+$/ || $4 <= 0 ||
            $5 != "ms" || $6 !~ /^[0-9]+[.][0-9]+$/ || $6 <= 0 ||
            (i > 1 && $4 >= prev[FILENAME]) || (i == 6 && $4 >= 0.05)) exit 1
        prev[FILENAME] = $4
        if (NR == FNR) {
            loss[i] = $4
            ms[i] = $6
        } else {
            if ($4 != loss[i]) {
                print "Loss mismatch at step", $2, loss[i], $4 > "/dev/stderr"
                exit 1
            }
            printf "step %s loss %s nvproxy_ms %s guest_ms %s\n", $2, $4, ms[i], $6
        }
    }
    END { if (ARGV[1] == ARGV[2] || count[ARGV[1]] != 6 || count[ARGV[2]] != 6) exit 1 }
' "$1" "$2"
