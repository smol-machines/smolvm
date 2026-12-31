# Run on a dedicated GPU. Match the six two-second windows to the same
# process. Skip 350 ms at each edge to tolerate small clock differences.
function fail(reason) {
    print reason > "/dev/stderr"
    bad = 1
    exit 1
}
BEGIN {
    if (cache_gib == "") cache_gib = 7
    if (cache_gib != 7 && cache_gib != 10) fail("Expected 7 or 10 GiB cache")
}
NR == FNR {
    if ($1 == "state") {
        ++n
        if (NF != 3 || $3 !~ /^[0-9]+$/ || $3 < t[n-1] + 2000 ||
            $2 != (n % 2 ? "idle" : "awake"))
            fail("Unexpected vLLM state sequence")
        t[n] = $3
    }
    next
}
{
    if (split($0, fields, /, */) != 3 || fields[2] !~ /^[0-9]+$/ ||
        fields[3] !~ /^[0-9]+$/ || split(fields[1], dt, /[\/:. ]/) != 7)
        fail("Expected nvidia-smi timestamp,pid,used_memory in MiB")
    ms = mktime(dt[1]" "dt[2]" "dt[3]" "dt[4]" "dt[5]" "dt[6])*1000 + dt[7]
    pid = fields[2]
    mib = fields[3]+0
    # Normally a second large workload invalidates the comparison. In
    # handoff mode require one fresh process in each idle interval.
    if (mib >= 7168) {
        if (!owner) {
            if (handoff && ms >= t[1]) fail("Missing initial server allocation")
            owner = pid
        } else if (owner != pid) {
            if (!handoff) fail("Multiple GPU workloads in capture")
            for (i = 1; i <= n; i += 2)
                if (ms >= t[i] + 1800 && ms < t[i+1]) break
            if (i > n || (job[i] && job[i] != pid) || (seen[pid] && seen[pid] != i))
                fail("Unexpected GPU workload outside its handoff")
            job[i] = pid
            seen[pid] = i
            if (mib >= 8192) held[ms] = i
        }
    }
    if (handoff && owner == pid) resident[ms] = mib
    for (i = 1; i <= n; i++) {
        if (ms < t[i] + 350 || ms > t[i] + 1650) continue
        if (ms <= last[pid,i]) continue
        if (!samples[pid,i]) first[pid,i] = ms
        last[pid,i] = ms
        samples[pid,i]++
        if (i % 2) {
            if (mib > high[pid,i]) high[pid,i] = mib
        } else if (samples[pid,i] == 1 || mib < low[pid,i]) low[pid,i] = mib
    }
}
END {
    if (bad) exit 1
    if (n != 6 || !owner) fail("Missing sleep cycles or GPU process")
    for (ms in held) {
        if (!(ms in resident) || resident[ms] > 1024)
            fail("Sleeping server missing or using over 1 GiB during handoff")
        i = held[ms]
        if (!begin[i] || ms+0 < begin[i]) begin[i] = ms+0
        if (ms+0 > finish[i]) finish[i] = ms+0
        overlap[i]++
    }
    for (i = 1; i <= n; i += 2) {
        if (samples[owner,i] < 4 || samples[owner,i+1] < 4 ||
            last[owner,i] - first[owner,i] < 500 ||
            last[owner,i+1] - first[owner,i+1] < 500)
            fail("Missing GPU samples in a sleep or wake window")
        idle = high[owner,i]
        awake = low[owner,i+1]
        if (cache_gib == 10 && awake <= 12288) fail("Workload stayed within the old 12 GiB limit")
        if (awake - idle < cache_gib * 1024) fail("Less than the configured KV cache was released")
        if (handoff && (overlap[i] < 4 || finish[i] - begin[i] < 500))
            fail("Missing simultaneous 8 GiB job and sleeping server")
        printf "cycle %d: idle <= %d MiB, awake >= %d MiB, released >= %d MiB\n", (i+1)/2, idle, awake, awake-idle
    }
}
