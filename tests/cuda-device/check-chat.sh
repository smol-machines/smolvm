#!/usr/bin/env bash
# Compare successful streaming-chat.py runs, including disconnect recovery.
set -euo pipefail
cycles=0
if [[ ${1:-} == --sleep ]]; then
    cycles=1
    shift
fi
if [[ ( $# != 2 && $# != 3 ) || $1 -ef $2 ]]; then
    echo "usage: $0 [--sleep] NVPROXY_LOG GUEST_LOG [BROKER_LOG]" >&2
    exit 2
fi

summary() {
    awk -v cycles="$cycles" '
        /^ready_s / {
            if (NF != 2 || $2 !~ /^[0-9]+[.][0-9]+$/ || $2 <= 0) bad = 1
            ready++
        }
        /^first_serial_content_ms / {
            if (!ready || NF != 4 || $3 != "first_serial_total_ms" ||
                $2 !~ /^[0-9]+[.][0-9]+$/ || $4 !~ /^[0-9]+[.][0-9]+$/ ||
                $2 <= 0 || $4 + 0 < $2 + 0) bad = 1
            serial++
        }
        /^responses \[".*"\]$/ { answers++; print }
        /^\/sleep\?level=1 ms [0-9.]+$/ {
            if (!cycles || !answers || sleeps != rounds || wakes != rounds || $3 <= 0)
                bad = 1
            sleeps++
        }
        /^\/wake_up ms [0-9.]+$/ {
            if (!cycles || sleeps != wakes + 1 || $3 <= 0) bad = 1
            wakes++
        }
        /^disconnect [^ ]+$/ {
            if (rounds != 1 || (cycles && wakes != 2)) bad = 1
            disconnects++
        }
        /^round [0-9]+ median_first_content_ms [0-9.]+ max_request_ms [0-9.]+$/ {
            if (cycles && wakes != rounds + 1) bad = 1
            if ($2 != rounds + 0 || $4 <= 0 || $6 < $4 || (rounds && !disconnects))
                bad = 1
            longest = $6
            rounds++
        }
        /^batch / {
            if (NF != 8 || $2 !~ /^[012]$/ || $2 != batches + 0 || rounds != batches + 1 ||
                $3 != "completion_tokens" || $4 !~ /^(256|1024)$/ ||
                (batches && $4 != total) || $5 != "wall_ms" ||
                $6 !~ /^[0-9]+[.][0-9]+$/ || $6 <= 0 || $6 + 0.006 < longest ||
                $7 != "tokens_per_s" || $8 !~ /^[0-9]+[.][0-9]+$/ || $8 <= 0)
                exit 1
            # Allow rounding of the recorded wall time and rate.
            if (($8 - 0.005) * ($6 - 0.0005) > $4 * 1000 ||
                ($8 + 0.005) * ($6 + 0.0005) < $4 * 1000)
                exit 1
            total = $4
            batches++
        }
        /^turn / {
            if (batches != 3 || NF != 4 || $2 !~ /^[0-7]$/ || $2 != turns + 0 ||
                $3 !~ /^[1-9][0-9]*$/ || $3 > 256 || length($4) != 64 ||
                $4 ~ /[^0-9a-f]/ || seen[$4]++) exit 1
            turns++
            print
        }
        END {
            if (bad || wakes != 3 * cycles || sleeps != wakes ||
                ready != 1 || serial != 1 || answers != 1 ||
                disconnects != 1 || rounds != 3 || batches != 3 || turns != 8) exit 1
            print "completion_tokens", total
        }
    ' "$1"
}
reference=$(summary "$1") || { echo "Incomplete nvproxy stream test" >&2; exit 1; }
guest=$(summary "$2") || { echo "Incomplete guest stream test" >&2; exit 1; }
if [[ $reference != "$guest" ]]; then
    echo "Chat responses or completion counts differ" >&2
    exit 1
fi
awk -f "$(dirname "$0")/check-release.awk" "${3:-$2}"
echo "Matched eight natural chat turns and three fixed-length rounds with a disconnect"
# Combine the three batches by elapsed time. A mean of the per-batch rates
# would give a short, fast batch the same weight as a long one.
printf '%-10s %9s %15s %12s %12s %12s\n' runtime ready_s first_ms first_end_ms max_batch_ms tokens/s
awk '
    FNR == 1 { backend++ }
    /^ready_s / { ready[backend] = $2 }
    /^first_serial_content_ms / { first[backend] = $2; complete[backend] = $4 }
    /^batch / {
        tokens[backend] += $4
        elapsed[backend] += $6
        if ($6 + 0 > longest[backend]) longest[backend] = $6 + 0
    }
    END {
        for (i = 1; i <= 2; i++)
            printf "%-10s %9.2f %15.2f %12.2f %12.2f %12.2f\n", (i == 1 ? "nvproxy" : "smolvm"),
                ready[i], first[i], complete[i], longest[i], 1000 * tokens[i] / elapsed[i]
    }
' "$1" "$2"
