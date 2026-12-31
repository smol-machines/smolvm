#!/usr/bin/env bash
# Compare completed PyTorch runs and check that the guest really reopened storage.
set -euo pipefail
expandable=0
if [[ ${1:-} == --expandable ]]; then
    expandable=1
fi
if [[ $# != 2 && $# != 3 ]]; then
    echo "usage: $0 NVPROXY_LOG|--expandable GUEST_LOG [BROKER_LOG]" >&2
    exit 2
fi
[[ ! $1 -ef $2 ]] || { echo "Expected independent backend logs" >&2; exit 1; }
broker=${3:-$2}
awk -f "$(dirname "$0")/check-release.awk" "$broker"
reference=$1
if ((expandable)); then reference=/dev/null; fi
awk -v expandable="$expandable" '
    function fail(reason) {
        print FILENAME ":" FNR ": " reason > "/dev/stderr"
        bad = 1
        exit 1
    }
    function timing(field, label) {
        if (field !~ ("^" label "=[0-9]+[.][0-9]+$")) fail("invalid timing")
        sub(/^[^=]+=/, "", field)
        return field + 0
    }
    BEGIN {
        n = 0
        phase[0] = "reopen"
        phase[1] = "retain"
        phase[2] = "reopen-after-release"
    }
    mode == "broker" {
        if (expandable && /^share /) {
            if ($0 == "share op=0 status=0 index=0 bytes=0") attaches++
            else if ($0 == "share op=1 status=0 index=0 bytes=0") exports++
            else if ($0 == "share op=2 status=0 index=0 bytes=20971520") imports++
            else fail("unexpected descriptor operation")
        }
        if (/^IPC import /) {
            if (expandable) fail("expected descriptor imports")
            if ($0 != "IPC import status=0") fail("IPC import failed")
            imports++
        }
        next
    }
    mode == "guest" && !expandable && !rounds { fail("missing reference result") }
    mode == "ref" && rounds && /^(workers=|round |tensor IPC passed)/ { fail("extra reference results") }
    /^workers=/ {
        if (pending || finished || NF != 3 || $1 !~ /^workers=[1-9][0-9]*$/ ||
            $2 != "phase=" phase[n % 3] || $3 != "rounds=70") fail("invalid phase")
        sub(/^workers=/, "", $1)
        if (n % 3 == 0) workers = $1
        if (workers != $1) fail("worker count changed within run")
        if (mode == "ref") counts[n] = workers
        else if (!expandable && counts[n] != workers) fail("guest and reference workloads differ")
        pending = 1
        next
    }
    /^round / {
        if (!pending || NF != 3) fail("unexpected round result")
        median = timing($2, "median_us")
        tail = timing($3, "p95_us")
        if (median <= 0 || tail < median) fail("invalid round latency")
        if (mode == "ref") {
            baseline[n] = median
            p95[n] = tail
        } else if (expandable) {
            result[n] = sprintf("%d %s %.1f %.1f", workers, phase[n % 3], median, tail)
        } else {
            result[n] = sprintf("%d %s %.1f %.1f %.2f %.1f %.1f", workers, phase[n % 3],
                                baseline[n], median, median / baseline[n], p95[n], tail)
        }
        if (mode == "guest" && n % 3 == 0) {
            # Two 80-round reopen phases and one import for the retained view.
            # Each reader imports the full tensor in 20 MiB segments or one IPC handle.
            segments = expandable ? int((workers * 16 + 19) / 20) : 1
            descriptors += segments
            expected += workers * 161 * segments
        }
        n++
        pending = 0
        next
    }
    /^tensor IPC passed$/ {
        if (pending || finished || !n || n % 3) fail("incomplete tensor run")
        if (mode == "ref") {
            rounds = n
            n = 0
        } else {
            if (expandable) rounds = n
            else if (n != rounds) fail("unmatched phases")
            finished = 1
        }
    }
    END {
        if (bad) exit 1
        if (!finished || !expected) fail("incomplete tensor run")
        if (imports != expected) fail("expected " expected " imports, saw " (imports + 0))
        if (expandable) {
            if (attaches != descriptors || exports != descriptors) fail("wrong descriptor count")
            print "workers phase guest_us guest_p95_us"
        } else print "workers phase nvproxy_us guest_us guest/ref nvproxy_p95_us guest_p95_us"
        for (i = 0; i < rounds; i++) print result[i]
        print "Verified", imports, "guest imports"
    }
' mode=ref "$reference" mode=guest "$2" mode=broker "$broker"
