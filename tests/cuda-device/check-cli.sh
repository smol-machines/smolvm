#!/usr/bin/env bash
# Run only with the disposable patched VMM and guest kernel on a dedicated GPU.
set -euo pipefail
cd "$(dirname "$0")"
: "${SMOLVM:?set the absolute path to the cuda-device build}"
: "${SMOLVM_LIB_DIR:?set the path to the test runtime}"
: "${CUDA_HOME:=/opt/cuda}"
unset SMOLNV_TEST_BRIDGE SMOLNV_TEST_DISCOVERY
unset SMOLVM_FORKABLE
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cc -Wall -Wextra -Werror bridge-context.c -L"$SMOLVM_LIB_DIR" -lkrun -o "$work/context"
LD_LIBRARY_PATH="$SMOLVM_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$work/context"
cc -O2 -Wall -Wextra -Werror -I../../crates/smol-nvidia/native broker-policy.c -o "$work/policy"
touch "$work/fixture"
"$work/policy" "$work/fixture"
export SMOLVM_CUDA_DEVICE_DIR="$work/device"
selected=$(nvidia-smi --query-gpu=uuid --format=csv,noheader)
bash ../../crates/smol-nvidia/build-device.sh "$SMOLVM_CUDA_DEVICE_DIR" "$selected"
# Record each launch in the disposable bundle and verify socket cleanup on exit.
mv "$work/device/broker" "$work/device/real-broker"
cat > "$work/device/broker" <<'BROKER'
#!/usr/bin/env bash
set -euo pipefail
dir=$(dirname "$1")
[[ $(stat -c %a "$dir") == 700 && $(dirname "$SMOLNV_TEST_BRIDGE") == "$dir" ]]
echo "$dir" >> "$(dirname "$0")/sessions"
echo "$$" > "$(dirname "$0")/pid"
exec "$(dirname "$0")/real-broker" "$@" 2>"$(dirname "$0")/broker.log"
BROKER
chmod 700 "$work/device/broker"
root="$work/image"
mkdir -p "$root"/{bin,lib64,lib,dev,etc,tmp,proc,run,sys,root,opt}
cc -O2 -I"$CUDA_HOME/include" monitor.c -l:libnvidia-ml.so.1 -o "$root/bin/monitor"
cc -O2 -I"$CUDA_HOME/include" workers.c -lcuda -o "$root/bin/workers"
cc -O2 -I"$CUDA_HOME/include" -DWORKERS=8 workers.c -lcuda -o "$root/bin/eight-workers"
cc -O2 -I"$CUDA_HOME/include" -DALIGN_WORKERS workers.c -lcuda -o "$root/bin/aligned-workers"
cc -O2 -I"$CUDA_HOME/include" -DFORK_BEFORE_CUDA workers.c -lcuda -o "$root/bin/fork-workers"
cc -O2 -I"$CUDA_HOME/include" vmm-pool.c -lcuda -o "$root/bin/vmm-pool"
cc -O2 -I"$CUDA_HOME/include" quota.c -lcuda -o "$root/bin/quota"
cc -O2 -I"$CUDA_HOME/include" process-memory.c -lcuda -l:libnvidia-ml.so.1 -o "$root/bin/process-memory"
# Only copy the minimal C runtime. Driver libraries must come from the CLI.
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
for name in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1; do
    cp -L "$(cc -print-file-name="$name")" "$root/lib/"
done
run() {
    "$SMOLVM" machine run --cuda -e LD_LIBRARY_PATH=/lib --mem "${guest_memory:-1024}" --cpus 2 -I "$root" -- "$@"
}
workers() {
    local log="$work/device/broker.log"
    if ! run /bin/workers "$@" || ! awk -v require_fresh=1 -v require_reuse=1 \
        -v min_pins=25 -v min_maps=86 -f check-release.awk "$log"; then
        echo "CUDA worker failure with $guest_memory MiB of guest RAM" >&2
        grep -E 'failed|unconfirmed|status=[1-9]|notifications=|connections=' "$log" >&2 || true
        return 1
    fi
}
# Forward ordinary libkrun functions to the real runtime but reject the
# bridge protocol. Neither a fresh run nor a restart may launch a broker.
mkdir "$work/stale"
ln -s "$SMOLVM_LIB_DIR/libkrunfw.so.5" "$work/stale/libkrunfw.so.5"
cc -shared -fPIC -x c - -o "$work/stale/libkrun.so" -Wl,--no-as-needed \
    -L"$SMOLVM_LIB_DIR" -Wl,-rpath,"$SMOLVM_LIB_DIR" -lkrun <<'C'
#include <stdint.h>
#include <errno.h>
int32_t krun_set_nvidia_bridge_v2(uint32_t ctx, const char *path, uint8_t abi) {
    return -EPROTO;
}
C
if SMOLVM_LIB_DIR="$work/stale" run /bin/monitor >"$work/log" 2>&1; then exit 1; fi
grep -q 'NVIDIA bridge protocol mismatch' "$work/log"
[[ ! -e $work/device/sessions ]]
# A stock guest kernel has no NVIDIA ABI getter. Also reject an older
# guest protocol even when libkrun itself is current.
mkdir "$work/guest-mismatch"
ln -s "$SMOLVM_LIB_DIR/libkrun.so" "$work/guest-mismatch/libkrun.so"
for getter in '' 'unsigned char krunfw_nvidia_abi(void) { return 0; }'; do
    cc -shared -fPIC -x c - -o "$work/guest-mismatch/libkrunfw.so.5" <<<"$getter"
    if SMOLVM_LIB_DIR="$work/guest-mismatch" run /bin/monitor >"$work/log" 2>&1; then exit 1; fi
    grep -q 'lacks a compatible NVIDIA guest kernel' "$work/log"
    [[ ! -e $work/device/sessions ]]
done
# Both stale and pre-versioned bundles must fail before starting a broker.
mv "$work/device/driver-version" "$work/version"
if run /bin/monitor >"$work/log" 2>&1; then exit 1; fi
grep -q 'cannot read driver-version' "$work/log"
echo 0.00.00 > "$work/device/driver-version"
if run /bin/monitor >"$work/log" 2>&1; then exit 1; fi
grep -q 'NVIDIA driver mismatch .*bundle 0.00.00' "$work/log"
[[ ! -e $work/device/sessions ]]
mv "$work/version" "$work/device/driver-version"
mv "$work/device/gpu-uuid" "$work/uuid"
echo GPU-00000000-0000-0000-0000-000000000000 > "$work/device/gpu-uuid"
if run /bin/monitor >"$work/log" 2>&1; then exit 1; fi
grep -q "assigned NVIDIA GPU not found" "$work/log"
[[ ! -e $work/device/sessions ]]
# Also exercise automatic selection on this single-card test host.
rm "$work/device/gpu-uuid"
# Occupy the first published port and the former relay path. The device
# endpoint must be independent of the application's socket assignments.
"$SMOLVM" machine run --cuda --expose-socket "/tmp/discovery.sock:$work/app.sock" \
    -e LD_LIBRARY_PATH=/lib --mem 1024 --cpus 2 -I "$root" -- /bin/monitor
mv "$work/uuid" "$work/device/gpu-uuid"
# A requested budget must never silently fall back to a different backend.
for limit in 0 1536 263168; do
    if "$SMOLVM" machine run --cuda --cuda-vram-limit-mib "$limit" -I "$root" \
        -- /bin/monitor >"$work/log" 2>&1; then
        exit 1
    fi
    grep -Eq 'multiple of 1024|GPU allocation budget' "$work/log"
done
for limit in "" 2048; do
    args=()
    if [[ -n $limit ]]; then args=(--cuda-vram-limit-mib "$limit"); fi
    if env -u SMOLVM_CUDA_DEVICE_DIR "$SMOLVM" machine run --cuda "${args[@]}" \
        -I "$root" -- /bin/monitor >"$work/log" 2>&1; then
        exit 1
    fi
    grep -q "requires a virtual GPU bundle" "$work/log"
done
cat >"$work/Smolfile" <<EOF
image = "$root"
cuda = true
memory = 2048
user = "1000"
env = ["LD_LIBRARY_PATH=/lib", "EXPECTED_UID=1000"]
cmd = ["/bin/process-memory", "--two-gib"]
EOF
# A project file cannot grant itself access to the host GPU.
if "$SMOLVM" machine run -s "$work/Smolfile" >"$work/log" 2>&1; then exit 1; fi
grep -q 'pass --cuda explicitly' "$work/log"
for extra in 'init = ["true"]' 'gpu = true' $'[fork]\nenabled = true' 'volumes = ["/tmp:/opt/smolvm-nvidia:ro"]'; do
    cp "$work/Smolfile" "$work/conflict"
    printf '%s\n' "$extra" >>"$work/conflict"
    if "$SMOLVM" machine run --cuda -s "$work/conflict" >"$work/log" 2>&1; then exit 1; fi
    grep -q 'virtual GPUs require' "$work/log"
done
"$SMOLVM" machine run --cuda --cuda-vram-limit-mib 2048 -s "$work/Smolfile"
guest_memory=2048 run /bin/vmm-pool
# At least the 28 access and 28 unmap operations in each of six rounds.
# Scheduling may prevent coalescing, so do not require a timing threshold.
awk -F'[ =]' '/^memory requests=/ { ok = ($3 >= 336 && $5 > 0 && $5 <= $3) }
    END { exit !ok }' "$work/device/broker.log"
expected_sessions=12
if [[ ${CUDA_TEST_LARGE_CACHE:-0} == 1 ]]; then
    ((expected_sessions+=1))
    "$SMOLVM" machine run --cuda --cuda-vram-limit-mib 10240 -I "$root" --mem 2048 \
        -e LD_LIBRARY_PATH=/lib -- /bin/quota --large-cache
    awk -f check-release.awk "$work/device/broker.log"
fi
if [[ ${CUDA_TEST_EXTENDED_CACHE:-0} == 1 ]]; then
    ((expected_sessions+=1))
    "$SMOLVM" machine run --cuda --cuda-vram-limit-mib 14336 -I "$root" --mem 2048 \
        -e LD_LIBRARY_PATH=/lib -- /bin/quota --extended-cache
    awk -f check-release.awk "$work/device/broker.log"
fi
if [[ ${CUDA_TEST_WIDE_CACHE:-0} == 1 ]]; then
    ((expected_sessions+=1))
    "$SMOLVM" machine run --cuda --cuda-vram-limit-mib 18432 -I "$root" --mem 2048 \
        -e LD_LIBRARY_PATH=/lib -- /bin/quota --wide-cache
    awk -f check-release.awk "$work/device/broker.log"
fi
guest_memory=1024 run /bin/quota --small
awk -v min_pins=5 -f check-release.awk "$work/device/broker.log"
[[ $(grep -c "OS descriptor .* status=0 pages=24576 " "$work/device/broker.log") == 2 ]]
guest_memory=1024 workers
# Cover contiguous RAM and high RAM beyond the x86 MMIO hole.
guest_memory=3072 workers
guest_memory=3072 run /bin/aligned-workers
guest_memory=3072 run /bin/fork-workers
# Exercise repeated concurrent device opens on a single long-lived broker.
guest_memory=8192 workers --stress
guest_memory=8192 run /bin/eight-workers --stress
awk -v require_fresh=1 -v require_reuse=1 -v min_pins=48 -v min_maps=160 -f check-release.awk "$work/device/broker.log"
# A successful guest command can still hide a VMM abort during teardown.
trace=()
if command -v strace >/dev/null; then
    trace=(strace -f -qq -e trace=tgkill -e signal=SIGABRT -o "$work/exit.trace")
fi
"${trace[@]}" "$SMOLVM" machine run --cuda -e LD_LIBRARY_PATH=/lib --mem 1024 --cpus 2 \
    -I "$root" -- /opt/smolvm-nvidia/nvidia-smi -L | grep "^GPU 0:" | grep -F "(UUID: $selected)"
if (( ${#trace[@]} )); then
    awk '/SIGABRT/ { print > "/dev/stderr"; exit 1 }' "$work/exit.trace"
fi
rc=0
run /bin/missing || rc=$?
[[ $rc == 127 ]]
# The former host daemon and shim-based create paths must be unavailable.
if "$SMOLVM" _cuda-daemon --help >"$work/log" 2>&1; then exit 1; fi
if "$SMOLVM" machine create --cuda --name "old-gpu-$$" >"$work/log" 2>&1; then exit 1; fi
grep -q "use machine run --cuda --detach" "$work/log"
# Without --cuda leave the bundle untouched. Reject unnamed detached runs.
cp /usr/bin/true "$root/bin/"
SMOLVM_CUDA_DEVICE_DIR="$work/nonexistent" "$SMOLVM" machine run \
    -e LD_LIBRARY_PATH=/lib -I "$root" -- /bin/true
if "$SMOLVM" machine run --cuda --detach -I "$root" -- /bin/true >"$work/log" 2>&1; then
    exit 1
fi
grep -q 'virtual GPUs require' "$work/log"
[[ $(wc -l < "$work/device/sessions") == $expected_sessions ]]
while read -r dir; do
    [[ ! -e $dir ]]
done < "$work/device/sessions"

# Kill just the owning CLI with live guest GPU memory. A VM that outlives
# its broker is unusable. Restrict the test to its own ephemeral state.
export XDG_DATA_HOME="$work/data" XDG_CACHE_HOME="$work/cache" XDG_CONFIG_HOME="$work/config"
rm -f "$work/device/pid"
"$SMOLVM" machine run --cuda -e LD_LIBRARY_PATH=/lib --mem 2048 --cpus 2 \
    -I "$root" -- /bin/process-memory --hold >"$work/held.log" 2>&1 &
owner=$!
for ((i=0; i<100; i++)); do
    kill -0 "$owner" || { cat "$work/held.log"; exit 1; }
    if [[ -s "$work/device/pid" ]]; then
        broker=$(cat "$work/device/pid")
        if nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits |
            awk -F, -v pid="$broker" '$1 == pid && $2+0 >= 256 {found=1} END {exit !found}'; then
            break
        fi
    fi
    sleep 0.1
done
[[ $i -lt 100 ]]
vmm=$(pgrep -P "$owner" -f ' _boot-vm-owned ' )
[[ $vmm =~ ^[0-9]+$ ]]
session=$(tail -1 "$work/device/sessions")
kill -KILL "$owner"
wait "$owner" 2>/dev/null || [[ $? == 137 ]]
live() {
    [[ -r /proc/$1/stat ]] && awk '{sub(/^.*\) /, "")} $1 != "Z" {live=1} END {exit !live}' "/proc/$1/stat" 2>/dev/null
}
for ((i=0; i<250; i++)); do
    if ! live "$vmm" && ! live "$broker"; then break; fi
    sleep 0.1
done
echo "Owner exit after live allocation, broker=$broker vmm=$vmm elapsed_ticks=$i"
[[ $session == /tmp/smolnv-?????? ]]
rm -f "$session/socket" "$session/private"
rmdir "$session"
[[ $i -lt 250 ]]

# The guest agent image must include crane for layer extraction.
# A docker-save image provides the workload and its arguments. The guest
# must resolve both before inserting the virtual device initializer.
mkdir "$work/archive"
tar --owner=0 --group=0 -cf "$work/archive/layer.tar" -C "$root" .
layer=$(sha256sum "$work/archive/layer.tar" | cut -d' ' -f1)
archive() {
    local user=$1 config
    (
        cd "$work/archive"
        cat >config.json <<JSON
{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:$layer"]},"config":{"User":"$user","Env":["LD_LIBRARY_PATH=/lib","EXPECTED_UID=$user"],"Entrypoint":["/bin/process-memory"],"Cmd":["--two-gib"]}}
JSON
        config=$(sha256sum config.json | cut -d' ' -f1).json
        mv config.json "$config"
        echo "[{\"Config\":\"$config\",\"RepoTags\":[\"gpu:test\"],\"Layers\":[\"layer.tar\"]}]" >manifest.json
        tar -cf "$work/image.tar" manifest.json "$config" layer.tar
    )
}
image_run() {
    "$SMOLVM" machine run --cuda --cuda-vram-limit-mib 2048 --mem 2048 --cpus 2 -I "$work/image.tar" "$@"
}
archive 0
image_run | grep -Fx 'process memory passed'
image_run -- /opt/smolvm-nvidia/nvidia-smi -L | grep '^GPU 0:'
archive 1000
image_run | grep -Fx "process memory passed"
image_run -- /opt/smolvm-nvidia/nvidia-smi -L | grep "^GPU 0:"

# Use private CLI state. A second CLI must find the same broker and budget
# without being given either a driver path or the host device directory.
for uid in 0 1000; do
(
    name="nv-job-$uid-$$"
    failed_session=
    # The VMM can terminate abnormally on loss of its GPU mapping channel.
    ulimit -c 0
    machine() { "$SMOLVM" --state-dir "$work/state" machine "$@"; }
    check_status() {
        machine status --name "$name" --json >"$work/status.json"
        grep -Eq '"cuda":[[:space:]]*true([,}]|$)' "$work/status.json"
        grep -Eq '"cuda_vram_limit_mib":[[:space:]]*2048([,}]|$)' "$work/status.json"
    }
    cache_env=(-e HOME=/missing-home)
    if [[ $uid == 0 ]]; then cache_env+=(-e TRITON_HOME=/tmp); fi
    machine run --cuda --user "$uid" -e "EXPECTED_UID=$uid" -d --name "$name" --cuda-vram-limit-mib 2048 \
        --mem 2048 --cpus 2 "${cache_env[@]}" -e LD_LIBRARY_PATH=/lib -e LIBRARY_PATH=/app/lib -I "$root" -- /bin/process-memory --hold
    trap 'machine delete -f --name "$name" >/dev/null' EXIT
    unset SMOLVM_CUDA_DEVICE_DIR
    wait_for_workload() {
        for ((i=0; i<100; i++)); do
            if nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits |
                awk -F, -v pid="$1" '$1 == pid && $2+0 >= 256 {found=1} END {exit !found}'; then
                return 0
            fi
            sleep 0.1
        done
        return 1
    }
    broker=$(cat "$work/device/pid")
    session=$(tail -1 "$work/device/sessions")
    wait_for_workload "$broker"
    check_status
    marker=$(find "$work/state" -type f -name nvidia-broker.pid)
    [[ -f $marker && $(cat "$marker") == "$broker "* ]]
    machine exec --name "$name" -- nvidia-smi -L | grep '^GPU 0:'
    # Enumeration can succeed while the extended PCI query reports [N/A].
    pci=(--query-gpu=pci.bus_id,pci.device_id,pci.sub_device_id,pci.domain,pci.bus,pci.device --format=csv,noheader)
    expected_pci=$(nvidia-smi "${pci[@]}")
    [[ -n $expected_pci && $expected_pci != *N/A* ]]
    machine exec --name "$name" -- nvidia-smi "${pci[@]}" | tr -d '\r' | grep -Fx "$expected_pci"
    # Live values change between reads. Require each counter supported by
    # the test GPU to produce a value, even when the result is zero.
    counters=clocks_event_reasons_counters
    machine exec --name "$name" -- nvidia-smi \
        --query-gpu="$counters.sw_power_cap,$counters.sw_thermal_slowdown,$counters.sync_boost" \
        --format=csv,noheader,nounits | tr -d '\r' | grep -Ex '[0-9]+, [0-9]+, [0-9]+'
    reject_snapshot() {
        if machine "$@" >"$work/log" 2>&1; then exit 1; fi
        grep -q 'cannot be branched, paused or checkpointed' "$work/log"
    }
    reject_snapshot pause --name "$name"
    reject_snapshot branch --from "$name" --name gpu-child
    reject_snapshot checkpoint --name "$name" --output "$work/test.checkpoint"
    if [[ -n ${SMOLVM_STANDARD:-} ]]; then
        SMOLVM="$SMOLVM_STANDARD" reject_snapshot pause --name "$name"
        SMOLVM="$SMOLVM_STANDARD" reject_snapshot branch --from "$name" --name gpu-child
        SMOLVM="$SMOLVM_STANDARD" reject_snapshot checkpoint --name "$name" --output "$work/test.checkpoint"
    fi
    machine exec --name "$name" -- /bin/process-memory --check-device-env fresh
    machine exec --name "$name" -- /bin/process-memory --with-worker | grep -Fx 'process memory passed'
    machine stop --name "$name"
    [[ ! -e $marker ]]
    if live "$broker"; then
        echo "GPU broker $broker still alive after stop" >&2
        exit 1
    fi
    if machine start --name "$name" >"$work/log" 2>&1; then exit 1; fi
    grep -q 'requires a virtual GPU bundle' "$work/log"
    if [[ -n ${SMOLVM_STANDARD:-} ]]; then
        SMOLVM="$SMOLVM_STANDARD" check_status
        if SMOLVM="$SMOLVM_STANDARD" machine start --name "$name" >"$work/log" 2>&1; then
            echo 'Standard CLI restarted a GPU machine without its broker' >&2
            exit 1
        fi
        grep -q 'start this virtual GPU with the device CLI' "$work/log" || {
            cat "$work/log" >&2
            exit 1
        }
        [[ ! -e $marker ]]
    fi
    mkdir -p "$work/other/guest"
    touch "$work/other/guest/init" "$work/other/broker"
    export SMOLVM_CUDA_DEVICE_DIR="$work/other"
    if machine start --name "$name" >"$work/log" 2>&1; then exit 1; fi
    grep -q 'must match the original driver bundle' "$work/log"
    export SMOLVM_CUDA_DEVICE_DIR="$work/device"
    if SMOLVM_LIB_DIR="$work/stale" machine start --name "$name" >"$work/log" 2>&1; then exit 1; fi
    grep -q 'NVIDIA bridge protocol mismatch' "$work/log"
    [[ ! -e $marker && $(tail -1 "$work/device/sessions") == "$session" ]]
    if machine start --name "$name" --branchable >"$work/log" 2>&1; then exit 1; fi
    grep -q 'requires a normal start' "$work/log"
    [[ $(tail -1 "$work/device/sessions") == "$session" ]]
    machine start --name "$name"
    unset SMOLVM_CUDA_DEVICE_DIR
    restarted=$(cat "$work/device/pid")
    [[ $restarted != "$broker" && $(tail -1 "$work/device/sessions") != "$session" ]]
    wait_for_workload "$restarted"
    [[ -f $marker && $(cat "$marker") == "$restarted "* ]]
    machine exec --name "$name" -- /bin/process-memory --check-device-env restarted
    machine exec --name "$name" -- /bin/process-memory --with-worker | grep -Fx 'process memory passed'
    # Lose the broker while the original workload owns a CUDA allocation.
    # A fresh start must reclaim the device without a manual stop or delete.
    if [[ $uid == 1000 ]]; then
        failed_session=$(tail -1 "$work/device/sessions")
        [[ $restarted =~ ^[1-9][0-9]+$ ]]
        read -r -d '' executable <"/proc/$restarted/cmdline"
        [[ $executable == "$work/device/real-broker" ]]
        read -r parent started < <(awk '{print $4, $22}' "/proc/$restarted/stat")
        [[ $parent -gt 1 && $(cat "$marker") == "$restarted $started" ]]
        kill -KILL "$restarted"
        for ((i=0; i<250; i++)); do
            if ! live "$parent" && ! live "$restarted"; then break; fi
            sleep 0.1
        done
        [[ $i -lt 250 ]]
        SMOLVM_CUDA_DEVICE_DIR="$work/device" machine start --name "$name"
        recovered=$(cat "$work/device/pid")
        [[ $recovered != "$restarted" && $(cat "$marker") == "$recovered "* ]]
        wait_for_workload "$recovered"
        machine exec --name "$name" -- /bin/process-memory --with-worker | grep -Fx 'process memory passed'
        restarted=$recovered
    fi
    machine delete -f --name "$name"
    trap - EXIT
    [[ ! -e $marker ]]
    if live "$restarted"; then
        echo "GPU broker $restarted still alive after delete" >&2
        exit 1
    fi
    for dir in "$session" "$failed_session" "$(tail -1 "$work/device/sessions")"; do
        if [[ -e $dir ]]; then
            echo "GPU session directory remains after delete ($dir)" >&2
            exit 1
        fi
    done
)
done
