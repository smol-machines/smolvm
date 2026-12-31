#!/usr/bin/env bash
# Compare the same CUDA toolkit binaries under nvproxy and a stock guest driver.
set -euo pipefail
cd "$(dirname "$0")"
: "${CUDA_HOME:=/opt/cuda}"
: "${CUDA_GUEST_LIB:=$CUDA_HOME/lib64}"
[[ $CUDA_GUEST_LIB == /* && -d $CUDA_GUEST_LIB ]] || exit 2
CUDA_GUEST_LIB=$(realpath "$CUDA_GUEST_LIB")
runsc=
if [[ $# == 2 && $1 == --runsc && $2 == /* && -x $2 && $EUID != 0 ]]; then
    runsc=$2
    command -v jq >/dev/null
elif [[ $# != 0 || -z ${REFERENCE_RUNNER:-} ]]; then
    echo "Pass --runsc /absolute/path/to/runsc (uses sudo -n) or set REFERENCE_RUNNER" >&2
    exit 2
fi
: "${SMOLVM:=smolvm}"
tmp=$(mktemp -d /tmp/smolvm-cuda.XXXXXXXX)
runtime=
cleanup() {
    rm -rf -- "$tmp"
    if [[ -n $runtime ]]; then
        if sudo -n mountpoint -q "$runtime/null-netns"; then
            sudo -n umount "$runtime/null-netns"
        fi
        sudo -n rm -f -- "$runtime/null-netns"
        sudo -n rmdir -- "$runtime"
    fi
}
trap cleanup EXIT
work="$tmp/probes"
root="$tmp/image"
mkdir -p "$work" "$root"/{bin,lib64,lib,dev,etc,tmp,proc,run,sys,root,opt}
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
for name in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1 libstdc++.so.6 libz.so.1; do
    cp -L "$(cc -print-file-name="$name")" "$root/lib/"
done

# Exercise the public launcher, its broker handshake and the guest entry
# point. Collect the broker trace outside the directories mounted in the VM.
unset SMOLNV_TEST_BRIDGE SMOLNV_TEST_DISCOVERY SMOLVM_FORKABLE
export SMOLVM_CUDA_DEVICE_DIR="$tmp/device"
bash ../../crates/smol-nvidia/build-device.sh "$tmp/device"
mv "$tmp/device/broker" "$tmp/device/real-broker"
cat >"$tmp/device/broker" <<'BROKER'
#!/bin/bash
dir=$(dirname "$0")
exec "$dir/real-broker" "$@" 2>"$dir/trace"
BROKER
chmod 700 "$tmp/device/broker"

# Reuse the guest's read-only image, driver, toolkit and compiled probes.
# Only the GPU transport changes. Never mount the host broker in runsc.
reference_probe() {
    local probe=$1
    if [[ -z $runsc ]]; then
        "$REFERENCE_RUNNER" "$work" "$probe"
        return
    fi
    local -a flags=(--network=none --nvproxy --ignore-cgroups)
    if [[ ${NVPROXY_ALLOW_UNSUPPORTED_DRIVER:-0} == 1 ]]; then
        flags+=(--nvproxy-driver-version="${NVPROXY_DRIVER_VERSION:-latest}" --nvproxy-allow-unsupported-driver)
    fi
    if [[ -z $runtime ]]; then
        if [[ ${NVPROXY_ALLOW_UNSUPPORTED_DRIVER:-0} == 1 ]]; then
            echo "nvproxy unsupported-driver override enabled" >&2
        fi
        runtime=$(sudo -n mktemp -d /run/smolvm-nvproxy.XXXXXXXX)
    fi
    for node in /dev/nvidia{0,ctl,-uvm}; do
        read -r major minor < <(stat -c '%t %T' "$node")
        printf '%s %d %d\n' "$node" "0x$major" "0x$minor"
    done |
        jq -Rn --arg probe "$probe" --arg vendor "$CUDA_GUEST_LIB" --arg base "$tmp" '
        def bind($source; $target):
            {source:$source, destination:$target, type:"bind", options:["rbind","ro"]};
        {ociVersion:"1.0.2",root:{path:"image",readonly:true},
         process:{terminal:false,user:{uid:0,gid:0},cwd:"/",args:[("/probes/"+$probe)],
            env:["PATH=/opt/smolvm-nvidia:/bin","HOME=/tmp",
                 "LD_LIBRARY_PATH=/opt/smolvm-nvidia:/lib:/vendor",
                 "NVIDIA_VISIBLE_DEVICES=0","NVIDIA_DRIVER_CAPABILITIES=compute,utility"]},
         mounts:[{destination:"/proc",type:"proc",source:"proc"},
                 {destination:"/sys",type:"sysfs",source:"sysfs"},
                 {destination:"/dev",type:"tmpfs",source:"tmpfs"},
                 {destination:"/tmp",type:"tmpfs",source:"tmpfs"},
                 bind($base+"/device/guest";"/opt/smolvm-nvidia"),
                 bind($base+"/probes";"/probes"),bind($vendor;"/vendor")],
         linux:{devices:[inputs|split(" ")|{path:.[0],type:"c",major:(.[1]|tonumber),minor:(.[2]|tonumber)}],
                namespaces:["pid","mount","network","ipc","uts"]|map({type:.})}}' >"$tmp/config.json"
    # Keep both log files out of the OCI process. runsc may change the
    # ownership of regular files passed as standard streams.
    sudo -n "$runsc" --root="$runtime" "${flags[@]}" run --bundle "$tmp" "probe-$probe" </dev/null 2> >(cat >&2) | cat
}

guest_probe() {
    local status=0 gib=${CUDA_TEST_DEVICE_GIB:-6}
    [[ $gib =~ ^[1-9][0-9]{0,2}$ ]] || return 2
    : >"$tmp/device/trace" || return 1
    "$SMOLVM" machine run --cuda -I "$root" --mem "${CUDA_TEST_MEMORY_MIB:-6144}" \
        --cpus "${CUDA_TEST_CPUS:-2}" --cuda-vram-limit-mib "$((gib * 1024))" \
        -v "$work:/probes:ro" -v "$CUDA_GUEST_LIB:/vendor:ro" \
        -e LD_LIBRARY_PATH=/lib:/vendor -e HOME=/tmp "$@" || status=$?
    cat "$tmp/device/trace" || return 1
    return "$status"
}
bash check-host.sh
cc -O2 -Wall -Wextra -Werror -pthread -I../../crates/smol-nvidia/native check-window.c -o "$work/check-window"
"$work/check-window"
src=toolkit
"$CUDA_HOME/bin/nvcc" -O2 -arch="${CUDA_ARCH:-native}" -cudart=static \
    "$src/mapped.cu" -lcuda -o "$work/mapped"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" \
    "$src/vmm_permissions.c" -lcuda -o "$work/vmm_permissions"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" "$src/contexts.c" -pthread -lcuda -o "$work/contexts"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" "$src/wide.c" -lcuda -o "$work/wide"
for linkage in static shared; do
    "$CUDA_HOME/bin/nvcc" -O2 -arch="${CUDA_ARCH:-native}" --cudart="$linkage" \
        "$src/square.cu" -o "$work/square-$linkage"
done
"$CUDA_HOME/bin/nvcc" -O2 -arch="${CUDA_ARCH:-native}" "$src/gemm.cu" -lcublas -o "$work/gemm"
cc -O2 -Wno-deprecated-declarations -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
    "$src/native_math.c" -lcudart -lcurand -lcusparse -lcusolver -o "$work/native_math"
cc -O2 -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
    "$src/pool.c" -lcudart -o "$work/pool"
cc -O2 -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
    managed_reuse.c -lcudart -o "$work/managed_reuse"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" managed_prefetch.c -lcuda -o "$work/managed_prefetch"
cc -O2 -I"$CUDA_HOME/include" self-p2p.c -l:libnvidia-ml.so.1 -o "$work/self-p2p"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" process-memory.c -lcuda -l:libnvidia-ml.so.1 -o "$work/process-memory"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" monitor.c -l:libnvidia-ml.so.1 -o "$work/monitor"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" workers.c -lcuda -o "$work/workers"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" pinned.c -lcuda -o "$work/pinned"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" vmm-pool.c -lcuda -o "$work/vmm-pool"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" attributes.c -lcuda -o "$work/attributes"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -DFORK_BEFORE_CUDA workers.c -lcuda -o "$work/workers-fork"
if [[ -n ${AFFINE_CUBIN:-} ]]; then
    cp "$AFFINE_CUBIN" "$work/affine.cubin"
else
    "$CUDA_HOME/bin/nvcc" -arch="${CUDA_ARCH:-native}" --cubin affine.cu -o "$work/affine.cubin"
fi
(cd "$work" && xxd -i affine.cubin >affine.h)
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -I"$work" -L"$CUDA_HOME/lib64" \
    activity.c -lcupti_static -lcuda -lstdc++ -lpthread -ldl -lrt -lm -o "$work/activity"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -I"$work" alternate.c -lcuda -o "$work/alternate"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -I"$work" -DFORK_BEFORE_CUDA alternate.c -lcuda -o "$work/forked"
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" "$src/share_fd.c" -lcuda -o "$work/share_fd"
extra=(stream_identity stream_priority_probe graph_events event_batch_probe async_allocation)
for probe in graph_memory managed_hints "${extra[@]}"; do
    cc -O2 -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
        "$src/$probe.c" -lcudart -lcuda -o "$work/$probe"
done
build_ipc() {
    local name=$1
    shift
    cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" "$@" \
        "$src/ipc.c" -lcudart -lcuda -l:libnvidia-ml.so.1 -o "$work/$name"
}
build_ipc ipc
build_ipc ipc_large -DIPC_BYTES=3221225472ULL -DIPC_READERS=3
if [[ ${CUDA_TEST_MANY_IPC:-0} == 1 ]]; then
    many=(-DIPC_BYTES=251658240ULL -DIPC_READERS=15)
    cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
        "$src/ipc_replace.c" -lcudart -o "$work/ipc_replace"
    build_ipc ipc_many "${many[@]}"
    build_ipc ipc_churn "${many[@]}" -DIPC_CHURN=1
    build_ipc ipc_blocking "${many[@]}" -DIPC_BLOCKING
    cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -DLARGE_POOL \
        "$src/share_fd.c" -lcuda -o "$work/share_fd_large"
    cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -DWORKERS=16 -DASYNC_POOL \
        workers.c -lcuda -o "$work/workers-pools"
    cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -DCONTEXT_COUNT=24 \
        "$src/contexts.c" -pthread -lcuda -o "$work/contexts_many"
    extra+=(contexts_many ipc_many ipc_blocking ipc_churn ipc_replace share_fd_large workers-pools)
fi
"$CUDA_HOME/bin/nvcc" -O2 -arch="${CUDA_ARCH:-native}" --cudart=shared \
    "$src/managed_large.cu" -o "$work/managed_large"

# The probe itself checks results, launch order and graph behavior.
# Compare only deterministic fields, keeping timings separate.
results() {
    if [[ $1 == native_math ]]; then
        grep -E '^(curand sum|cusparse y|cusolver x)=' "$2"
    else
        grep -E '^runtime_(blocks|smem|graph_flags)=|^PASS$' "$2"
    fi
}
for probe in activity mapped contexts attributes "${extra[@]}" ipc ipc_large share_fd pinned vmm_permissions wide vmm-pool self-p2p process-memory monitor workers workers-fork alternate forked square-static square-shared gemm native_math pool graph_memory \
             managed_hints managed_large managed_reuse managed_prefetch; do
    echo "$probe"
    reference_probe "$probe" >"$work/ref.log"
    profile=()
    if [[ $probe == ipc_many || $probe == ipc_blocking || $probe == ipc_churn || $probe == share_fd_large || $probe == workers-pools ]]; then
        profile=(CUDA_TEST_DEVICE_GIB=10 CUDA_TEST_MEMORY_MIB=24576 CUDA_TEST_CPUS=8)
    fi
    probe_env=()
    if [[ $probe == mapped ]]; then
        probe_env=(-e CUDA_TEST_PIN_LIMIT=1)
    fi
    if [[ $probe == ipc_replace ]]; then
        profile=(CUDA_TEST_MEMORY_MIB=8192 CUDA_TEST_CPUS=4)
    fi
    if [[ $probe == contexts_many ]]; then
        profile=(CUDA_TEST_DEVICE_GIB=10 CUDA_TEST_MEMORY_MIB=8192 CUDA_TEST_CPUS=4)
        probe_env=(-e CUDA_TEST_CONTEXT_LIMIT=1)
    fi
    if [[ $probe == ipc_large ]]; then
        probe_env=(-e CUDA_TEST_IPC_ACCOUNTING=1)
    fi
    if [[ $probe == wide ]]; then
        profile=(CUDA_TEST_DEVICE_GIB=256)
    fi
    if [[ $probe == managed_reuse ]]; then
        profile=(CUDA_TEST_DEVICE_GIB=8 CUDA_TEST_MEMORY_MIB=8192)
    fi
    if ! (
        if (( ${#profile[@]} )); then export "${profile[@]}"; fi
        guest_probe "${probe_env[@]}" -- "/probes/$probe"
    ) >"$work/guest.log" 2>&1; then
        grep -E 'UVM managed|managed bytes=.*window=0|VMM pin failure' "$work/guest.log" >&2 || true
        tail -40 "$work/guest.log" >&2
        exit 1
    fi
    marker=
    case "$probe" in
        gemm)
            for backend in ref guest; do
                printf "%s " "$backend"
                grep -E "^FP16 GEMM 1024 verified, [0-9.]+ us per multiply$" "$work/$backend.log"
            done
            awk -f check-release.awk "$work/guest.log"
            continue ;;
        contexts|contexts_many)
            peak=4
            count=10 # four initial, three replacements, three concurrent
            if [[ $probe == contexts_many ]]; then
                peak=24
                count=$((24 + 3 + 12 * 3))
                grep -Fxq 'context limit reached' "$work/guest.log"
            fi
            grep -Fxq 'contexts passed' "$work/ref.log"
            grep -Fxq 'contexts passed' "$work/guest.log"
            for op in allocation release; do
                [[ $(grep -Fxc "UVM semaphore $op status=0" "$work/guest.log") == "$count" ]]
            done
            awk -v require_fresh=1 -v require_reuse=1 -v min_pins=$((peak * 4)) -v min_maps=$((peak * 24)) \
                -f check-release.awk "$work/guest.log"
            continue ;;
        activity) marker="activity passed" ;;
        mapped)
            marker='mapped host memory passed'
            grep -Eq '^mapped capacity [0-9]+ recovered$' "$work/guest.log"
            grep -Eq '^memory lane pins=[1-9][0-9]*$' "$work/guest.log"
            [[ $(grep -Ec '^OS descriptor 4095 status=0 ' "$work/guest.log") -ge 2 ]] ;;
        attributes)
            for backend in ref guest; do
                grep -Fxq 'device attributes passed' "$work/$backend.log"
                grep '^attribute ' "$work/$backend.log" >"$work/$backend.attributes"
            done
            diff -u "$work/ref.attributes" "$work/guest.attributes"
            continue ;;
        pinned)
            marker='pinned transfers passed'
            grep -Fxq 'unaligned registration passed' "$work/ref.log"
            grep -Fxq 'unaligned registration passed' "$work/guest.log"
            registration=$(grep -Ex 'read-only file registration (passed|unsupported)' "$work/ref.log")
            grep -Fxq "$registration" "$work/guest.log"
            # A missing performance hint silently slows the first transfers.
            # Check the lifecycle directly instead of asserting a time limit.
            awk '/^CUDA boost / {
                if ($0 != "CUDA boost enabled=" (1 - n) " status=0") exit 1
                n++
            } END { if (n != 2) exit 1 }' "$work/guest.log"
            for backend in ref guest; do
                grep '^pinned .*mib=256 ' "$work/$backend.log" | sed "s/^/$backend /"
            done
            [[ $(grep -Ec '^OS descriptor [0-9]+ status=0 pages=65536 ' "$work/guest.log") -ge 2 ]] ;;
        stream_identity) marker="Stream identity and device passed" ;;
        stream_priority_probe)
            marker=PASS
            priority=$(grep '^priority_range=' "$work/ref.log")
            grep -Fxq "$priority" "$work/guest.log" ;;
        event_batch_probe) marker='EVENT-BATCH-OK creates=260 flags=2' ;;
        graph_events) marker='graph event ordering verified' ;;
        vmm_permissions) marker='retain OK' ;;
        wide)
            marker="96 GiB sparse GPU address range passed"
            physical=$(grep "^physical bytes=" "$work/ref.log")
            grep -Fxq "$physical" "$work/guest.log" ;;
        vmm-pool)
            marker="VMM pool passed"
            for backend in ref guest; do
                grep -Fxq "1024 VMM allocations passed" "$work/$backend.log"
                awk -v backend="$backend" '/^vmm_us / { print backend, $0 }' "$work/$backend.log"
            done ;;
        async_allocation) marker=PASS ;;
        share_fd|share_fd_large)
            marker="CUDA allocation and pool descriptor sharing passed"
            [[ $(grep -Fxc "pool import index=0 count=5" "$work/guest.log") -eq 42 ]]
            [[ $(grep -Fxc "pool import index=0 count=3" "$work/guest.log") -eq 21 ]]
            for backend in ref guest; do
                awk -F= '/^pool_round_ns=[1-9][0-9]*$/ { print $2 }' "$work/$backend.log" |
                    sort -n | awk -v backend="$backend" '
                        NR == 50 { median = $1 }
                        NR == 95 { p95 = $1 }
                        END {
                            if (NR != 100) exit 1
                            printf "%s pool round median_us=%.1f p95_us=%.1f\n", backend, median/1000, p95/1000
                        }'
            done
            if grep -q "unsupported control d07" "$work/guest.log"; then exit 1; fi
            if [[ $probe == share_fd_large ]]; then
                grep -Fxq "pool import index=0 count=128" "$work/guest.log"
                grep -Fxq "pool import index=128 count=2" "$work/guest.log"
            fi
            ;;
        ipc_replace)
            marker='IPC replacement passed'
            [[ $(grep -Fxc 'IPC import status=0' "$work/guest.log") == 24 ]]
            for backend in ref guest; do
                awk -F'[ =]' -v backend="$backend" '
                    /^round=/ {
                        if (NF != 12 || $2 != n || $4 != 1 - n % 2 ||
                            $10 < 1 || $11 != "max_read_us" || $12 <= 0) exit 1
                        ready += $6
                        elapsed += $8
                        worst += $12
                        n++
                    }
                    END {
                        if (n != 24) exit 1
                        printf "%s replacements=%d mean_ready_ms=%.2f mean_exit_ms=%.2f mean_max_read_us=%.1f\n",
                            backend, n, ready/n, elapsed/n, worst/n
                    }
                ' "$work/$backend.log"
            done ;;
        ipc|ipc_large|ipc_many|ipc_blocking|ipc_churn)
            readers=1
            if [[ $probe == ipc_large ]]; then readers=3; fi
            if [[ $probe == ipc_many || $probe == ipc_blocking || $probe == ipc_churn ]]; then readers=15; fi
            marker='IPC memory and event passed'
            for backend in ref guest; do
                awk -F '[= ]' -v backend="$backend" -v readers="$readers" '
                    /^ipc_reopen / {
                        if (NF != 17 || $2 != "reader" || $4 != "cycles" ||
                            $6 != "open_ns" || $8 != "close_ns" || $10 != "begin_ns" ||
                            $12 != "end_ns" || $14 != "use_ns" || $16 != "max_cycle_ns") exit 1
                        for (i = 3; i <= NF; i += 2)
                            if ($i !~ /^[0-9]+$/ || (i > 3 && !$i)) exit 1
                        mean = $7 + $9 + $15
                        if ($3 >= readers || seen[$3+0]++ || $5 != 64 || $13 <= $11 ||
                            $17 < mean || $17 > $13-$11 || mean*$5 > $13-$11) exit 1
                        using_ns += $15
                        if ($17 > worst) worst = $17
                        if (!n || $11 < first) first = $11
                        if (!n || $13 > last) last = $13
                        opening += $7
                        closing += $9
                        n++
                    }
                    END {
                        if (n != readers) exit 1
                        printf "%s readers=%d mean_open_us=%.1f mean_close_us=%.1f mean_use_us=%.1f max_cycle_ms=%.2f elapsed_ms=%.1f\n",
                            backend, n, opening/n/1000, closing/n/1000, using_ns/n/1000,
                            worst/1000000, (last-first)/1000000
                    }
                ' "$work/$backend.log"
            done
            if [[ $probe == ipc_large ]]; then
                [[ $(grep -Fxc 'IPC private accounting passed' "$work/guest.log") == 3 ]]
            fi
            grep -Fxq 'IPC export status=0' "$work/guest.log"
            [[ $(grep -Fxc 'IPC import status=0' "$work/guest.log") == $((65 * readers)) ]] ;;
    esac
    if [[ -n $marker ]]; then
        grep -Fxq "$marker" "$work/ref.log"
        grep -Fxq "$marker" "$work/guest.log"
        awk -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == alternate || $probe == forked ]]; then
        for backend in ref guest; do
            grep -Fxq "alternating workers passed" "$work/$backend.log"
            awk -v backend="$backend" '
                /^worker [01] round / {print backend, $0}
                /^paced worker=[01] count=256 p50_ns=[0-9]+ p95_ns=[0-9]+ p99_ns=[0-9]+$/ {
                    if (seen[$2]++) exit 1
                    split($4, p50, "="); split($5, p95, "="); split($6, p99, "=")
                    if (!p50[2] || p50[2]+0 > p95[2]+0 || p95[2]+0 > p99[2]+0) exit 1
                    print backend, $0
                }
                END { if (seen["worker=0"] != 1 || seen["worker=1"] != 1) exit 1 }
            ' "$work/$backend.log"
        done
        # Require fast delivery for at least 75% of 14 x 1024 launches.
        # One worker monopolizing the eventfd cannot meet this bound.
        # Discount all 512 launches in the additional concurrent phase.
        awk -v min_fast=11264 -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == monitor ]]; then
        # A single virtual GPU cannot be a member of a host NVSwitch fabric.
        grep -Fxq 'fabric state=0 cluster=0' "$work/guest.log"
        # Each metric gets a burst, eight paced reads and 2050 alternating reads.
        # Check actual broker traffic independently of wall clock speed.
        awk -F'[= ]' '/^utilization_reads=/ {
            if ($2 < 2059 || $2 >= 7058 || $4 < 2059 || $4 >= 6158) exit 1
            print; found++
        } END { if (found != 1) exit 1 }' "$work/guest.log"
        awk '
            /session close unconfirmed/ { bad = 1 }
            /^allocated root client/ { opened++ }
            /^(freed|released) root client/ { closed++ }
            END { exit (bad || !opened || opened != closed) }
        ' "$work/guest.log"
        for backend in ref guest; do
            grep "^hardware " "$work/$backend.log" >"$work/$backend.hardware"
            grep "^sample " "$work/$backend.log"
        done
        diff -u "$work/ref.hardware" "$work/guest.hardware"
        continue
    fi
    if [[ $probe == workers || $probe == workers-fork || $probe == workers-pools ]]; then
        workers=4
        if [[ $probe == workers-pools ]]; then workers=16; fi
        grep -Fxq "$workers concurrent CUDA workers passed" "$work/ref.log"
        grep -Fxq "$workers concurrent CUDA workers passed" "$work/guest.log"
        grep -Fxq 'CUDA worker restart passed' "$work/ref.log"
        grep -Fxq 'CUDA worker restart passed' "$work/guest.log"
        # Require simultaneous use beyond both previous limits (24 and 85).
        awk -v require_fresh=1 -v require_reuse=1 -v min_pins=25 -v min_maps=86 \
            -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == process-memory ]]; then
        grep -Fxq "process memory passed" "$work/ref.log"
        grep -Fxq "process memory passed" "$work/guest.log"
        awk -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == self-p2p ]]; then
        for backend in ref guest; do
            grep -Fxq 'cc_settings env=0 feature=0 debug=0 multi=0' "$work/$backend.log"
            grep -E '^self_p2p index=[0-4] status=[0-9]+$' "$work/$backend.log" \
                >"$work/$backend.status"
            [[ $(wc -l <"$work/$backend.status") == 5 ]]
        done
        diff -u "$work/ref.status" "$work/guest.status"
        grep -q '^GPU self query matrix=0 count=2 status=0$' "$work/guest.log"
        continue
    fi
    if [[ $probe == managed_reuse ]]; then
        [[ $(grep -Fxc 'managed lower half=1' "$work/guest.log") == 2 ]]
        grep -Fxq 'managed reuse passed' "$work/ref.log"
        grep -Fxq 'managed reuse passed' "$work/guest.log"
        awk -v min_maps=512 -v min_pins=24 -v require_reuse=1 -v require_managed=1 \
            -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == managed_prefetch ]]; then
        for backend in ref guest; do
            grep -Fxq "prefetch passed" "$work/$backend.log"
            echo "$backend"
            grep "^round " "$work/$backend.log"
        done
        grep -Eq '^managed lane migrations=[1-9][0-9]*$' "$work/guest.log"
        awk -v require_migration=1 -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == managed_hints ]]; then
        marker=$(grep -E '^CUDA [0-9]+ managed hints and contents passed$' "$work/ref.log")
        grep -Fxq "$marker" "$work/guest.log"
        awk -v require_migration=1 -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == managed_large ]]; then
        # Both readbacks check every word. Require each size to finish both phases.
        for backend in ref guest; do
            awk '
                BEGIN { split("4 16 64 128 256 512", sizes) }
                /^mib=/ {
                    if ($1 != "mib=" sizes[int(n / 2) + 1] ||
                        (n % 2 == 0 ? $3 !~ /^8passes_ms=/ : $3 !~ /^roundtrip_ms=/)) bad = 1
                    n++
                }
                END { exit (bad || n != 12) }
            ' "$work/$backend.log"
        done
        grep -Eq '^managed bytes=536870912 window=[1-9][0-9]*$' "$work/guest.log"
        awk -f check-release.awk "$work/guest.log"
        continue
    fi
    if [[ $probe == pool || $probe == graph_memory ]]; then
        marker='stream-ordered pools PASS'
        if [[ $probe == graph_memory ]]; then
            marker='graph memory OK'
            for backend in ref guest; do
                grep -E '^attr=[0-3] driver=[0-9]+ runtime=[0-9]+$' \
                    "$work/$backend.log" >"$work/$backend.attrs"
                [[ $(wc -l <"$work/$backend.attrs") == 4 ]]
            done
            diff -u "$work/ref.attrs" "$work/guest.attrs"
        fi
        grep -Fxq "$marker" "$work/ref.log"
        grep -Fxq "$marker" "$work/guest.log"
        awk -v require_pool=1 -f check-release.awk "$work/guest.log"
        continue
    fi
    results "$probe" "$work/ref.log" >"$work/expected"
    results "$probe" "$work/guest.log" >"$work/actual"
    diff -u "$work/expected" "$work/actual"
    if [[ $probe == native_math ]]; then
        [[ $(wc -l <"$work/actual") == 3 ]]
    else
        [[ $(wc -l <"$work/actual") == 4 ]]
        grep -Fxq PASS "$work/actual"
    fi
    cat "$work/actual"
    if grep -Eq 'session close unconfirmed|VMM pin failure' "$work/guest.log"; then
        echo "Guest driver cleanup or mapping failed" >&2
        exit 1
    fi
    if [[ $probe != native_math ]]; then
        for backend in ref guest; do
            printf '%s ' "$backend"
            grep -E '^(runtime_launch_us|runtime_submit_us|graph_16_us)=' "$work/$backend.log"
        done
    fi
done

# The bridge enforces limits that don't apply to the nvproxy reference.
unset CUDA_TEST_DEVICE_GIB
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" quota.c -lcuda -o "$work/quota"
if ! guest_probe -- /probes/quota \
    >"$work/quota.log" 2>&1 || ! grep -qx 'CUDA allocation limits, retry and readback passed' "$work/quota.log"; then
    tail -40 "$work/quota.log" >&2
    exit 1
fi
echo "CUDA allocation limits, retry and readback passed"
if ! CUDA_TEST_DEVICE_GIB=2 guest_probe -- /probes/quota --two-gib \
    >"$work/custom.log" 2>&1 || ! grep -qx 'Custom GPU budget and retry passed' "$work/custom.log"; then
    tail -40 "$work/custom.log" >&2
    exit 1
fi
echo "Custom GPU budget and retry passed"
if ! CUDA_TEST_DEVICE_GIB=8 CUDA_TEST_MEMORY_MIB=8192 guest_probe -- /probes/quota --managed >"$work/managed.log" 2>&1 ||
    ! grep -qx 'Shared managed budget and retry passed' "$work/managed.log" ||
    ! awk -f check-release.awk "$work/managed.log"; then
    tail -40 "$work/managed.log" >&2
    exit 1
fi
echo "Shared managed budget and retry passed"
if ! CUDA_TEST_DEVICE_GIB=2 guest_probe -- /probes/process-memory --two-gib >"$work/capacity.log" 2>&1 ||
    ! grep -qx 'process memory passed' "$work/capacity.log"; then
    tail -40 "$work/capacity.log" >&2
    exit 1
fi
echo "CUDA and NVML capacity accounting passed"
