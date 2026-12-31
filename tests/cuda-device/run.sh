#!/usr/bin/env bash
# Experimental Linux x86-64 probe. Run unprivileged with the test guest kernel.
set -euo pipefail
cd "$(dirname "$0")"
: "${SMOLVM:=smolvm}"
source ../../crates/smol-nvidia/driver.sh
resolve_nvidia_driver
[[ $(uname -sm) == 'Linux x86_64' && -c /dev/nvidiactl && -r $NVIDIA_DRIVER ]]
work=$(mktemp -d)
cleanup() {
    if [[ -n ${pid:-} ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
root=$work/root
mkdir -p "$root"/{bin,lib64,lib,dev,etc,tmp,proc,run,sys,root}
broker_opts=(-DSMOLNV_DRIVER_MAJOR="$NVIDIA_DRIVER_MAJOR")
if [[ ${1:-} == compute-eventfd ]]; then broker_opts+=(-DCHECK_EVENTFD); fi
if [[ ${1:-} == memory ]]; then broker_opts+=(-DCHECK_KVM_MEMORY); fi
cc -O2 -Wall -Wextra -Werror "${broker_opts[@]}" ../../crates/smol-nvidia/native/broker.c -o "$work/broker"
opts=()
vm_args=()
memory=1024
cpus=2
workload=()
unset SMOLNV_TEST_BRIDGE
case ${1:-discovery} in
    discovery)
        cp -L "$(dirname "$NVIDIA_DRIVER")/libnvidia-ml.so.1" "$root/lib/"
        ;;
    workload)
        memory=${CUDA_TEST_MEMORY_MIB:-6144}
        cpus=${CUDA_TEST_CPUS:-2}
        export SMOLNV_TEST_BRIDGE="$work/private"
        shift
        while (( $# )) && [[ $1 != -- ]]; do
            [[ ( $1 == -v || $1 == -e ) && $# -ge 2 ]] || exit 2
            vm_args+=("$1" "$2")
            shift 2
        done
        [[ $# -ge 2 && $1 == -- && $2 == /* ]] || exit 2
        shift
        workload=("$@") ;;
    compute|compute-eventfd)
        export SMOLNV_TEST_BRIDGE="$work/private"
        if [[ -n ${AFFINE_CUBIN:-} ]]; then
            cp "$AFFINE_CUBIN" "$work/affine.cubin"
        else
            nvcc -arch="${CUDA_ARCH:-native}" --cubin affine.cu -o "$work/affine.cubin"
        fi
        (cd "$work" && xxd -i affine.cubin >affine.h)
        opts+=(-DCHECK_CONTEXT -DCHECK_COMPUTE -I"$work") ;;
    bridge) export SMOLNV_TEST_BRIDGE="$work/private";opts+=(-DCHECK_CONTEXT) ;;
    context|memory) opts+=(-DCHECK_CONTEXT) ;;
    *) exit 2 ;;
esac
cc -Wall -Wextra -Werror "${opts[@]}" -I../../crates/smol-nvidia/native guest.c -o "$root/bin/guest" -ldl
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
cp -L "$NVIDIA_DRIVER" "$root/lib/libcuda.so.1"
# Carry matching glibc into the disposable image.
for binary in "$root/bin/guest" "$root/lib/libcuda.so.1"; do
    while read -r name arrow path _; do
        if [[ $name != */* && $arrow == '=>' && $path == /* ]]; then
            cp -L "$path" "$root/lib/$name"
        fi
    done < <(ldd "$binary")
done
uuid=$(nvidia-smi --query-gpu=uuid --format=csv,noheader)
[[ $uuid =~ ^GPU-[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]
uuid=${uuid#GPU-}
"$work/broker" "$work/socket" "${uuid//-/}" ${CUDA_TEST_DEVICE_GIB+"$CUDA_TEST_DEVICE_GIB"} &
pid=$!
for ((i=0; i<100; i++)); do
    [[ -S $work/socket ]] && break
    sleep .01
done
[[ -S $work/socket ]]
SMOLNV_TEST_DISCOVERY="$work/socket" "$SMOLVM" machine run -I "$root" --mem "$memory" --cpus "$cpus" \
    -e LD_LIBRARY_PATH=/lib "${vm_args[@]}" -- /bin/guest --guest "${workload[@]}"
kill "$pid"
wait "$pid"
pid=
