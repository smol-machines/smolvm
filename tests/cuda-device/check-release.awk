# Ordinary and fixed-address mappings advance independently. Keep every
# issued range, even after release, and reject partial overlap in either
# direction. Only exact managed restorations may bypass this check.
function reserve_range(base, size,    i) {
    for (i = ranges; i && start[i] > base; i--) {
        if (start[i] < base + size) return 0
        start[i+1] = start[i]
        finish[i+1] = finish[i]
    }
    if (i && finish[i] > base) return 0
    start[i+1] = base
    finish[i+1] = base + size
    ranges++
    return 1
}
/session close unconfirmed|managed release unconfirmed|unreleased CUDA allocations|VMM pin failure/ { bad = 1 }
/^managed migrations=[1-9][0-9]*$/ { migrations++ }
/^UVM range op=51 / { bad = 1 }
/^allocated root client/ { roots++ }
/^(freed|released) root client/ { roots-- }
/^OS descriptor [0-9]+ status=0/ {
    split($6, pin, "=")
    if (live[pin[2]]++) bad = 1
    pinned[pin[2]] = 1
    if (++live_pins > peak_pins) peak_pins = live_pins
    pins++
}
/^shared allocation window [0-9]+ installed/ {
    if (require_fresh || NF > 5) {
        if ($6 !~ /^gpa=[0-9]+$/ || $7 !~ /^bytes=[0-9]+$/) bad = 1
        split($6, address, "=")
        split($7, span, "=")
        if (span[2] + 0 <= 0 || address[2] % 4096 || span[2] % 4096 ||
            address[2] + 0 < 65 * 2^30 || address[2] + span[2] > 128 * 2^30) bad = 1
        if (NF > 7 && $8 !~ /^generation=[1-9][0-9]*$/) bad = 1
        if ($6 in bytes) {
            if (require_fresh || !$8 || owner[$6] != $8 || bytes[$6] != $7 ||
                mapped[$6]) bad = 1
            restored++
        } else {
            if (!reserve_range(address[2] + 0, span[2] + 0)) bad = 1
            owner[$6] = $8
            bytes[$6] = $7
        }
        if ($8) generations[$8] = 1
        mapped[$6] = 1
        window[$4] = $6
    }
    if (live[$4]++) bad = 1
    if (++live_maps > peak_maps) peak_maps = live_maps
    if (seen[$4]++) reused++
    maps++
}
/^shared allocation window [0-9]+ removed/ {
    if (--live[$4] < 0) bad = 1
    if ($4 in window) {
        delete mapped[window[$4]]
        delete window[$4]
    }
    if (pinned[$4]) {
        delete pinned[$4]
        live_pins--
    } else live_maps--
}
/^channel notifications=/ { split($2, a, "="); total += a[2] }
/^fast notifications=/ { split($2, a, "="); fast += a[2] }
/^shared notifications=/ { split($2, a, "="); shared += a[2] }
/^direct notifications=/ { split($2, a, "="); direct += a[2] }
/^paired notifications=/ { split($2, a, "="); paired += a[2] }
/^pool unmap / {
    if ($0 !~ /^pool unmap bytes=[1-9][0-9]* status=0$/) bad = 1
    unmapped++
}
END {
    if (peak_pins < min_pins || peak_maps < min_maps) bad = 1
    if (require_reuse && !reused) bad = 1
    if (require_managed && (!restored || length(generations) < 2)) bad = 1
    if (require_migration && !migrations) bad = 1
    if (require_pool && !unmapped) bad = 1
    if (shared > fast || (require_counter && (!shared || shared >= fast))) bad = 1
    for (k in live) if (live[k]) bad = 1
    if (paired > direct || (require_direct && !direct)) bad = 1
    if (bad || roots || !pins || !maps || !(fast + direct) || fast + direct < min_fast || fast + direct >= total) exit 1
    printf "Guest released %d pins and %d mappings, %d/%d fast notifications, %d direct (%d paired)\n", pins, maps, fast + direct, total, direct, paired
}
