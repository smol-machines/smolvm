#!/usr/bin/env bash
# Compare stock driver discovery across native, optional nvproxy and fresh guests.
set -euo pipefail
cd "$(dirname "$0")"
source ../../crates/smol-nvidia/driver.sh
resolve_nvidia_driver
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cc -Wall -Wextra -Werror -I../../crates/smol-nvidia/native guest.c -ldl -o "$work/discovery"
expected=$("$work/discovery" "$NVIDIA_DRIVER")
echo "Native $expected"
if [[ -n ${REFERENCE_RUNNER:-} ]]; then
    reference=$("$REFERENCE_RUNNER" "$work" discovery)
    echo "nvproxy $reference"
    [[ $reference == "$expected" ]] || exit 1
fi
physical=${expected##* memory=}
[[ $physical =~ ^[1-9][0-9]*$ ]]
gib=${CUDA_TEST_DEVICE_GIB-6}
[[ $gib =~ ^([1-9]|1[0-2])$ ]]
budget=$(( gib << 30 ))
guest="${expected% memory=*} memory=$(( physical < budget ? physical : budget ))"
for round in {1..5}; do
    rc=0
    bash run.sh >"$work/log" 2>&1 || rc=$?
    if [[ $rc != 0 ]] || ! grep -Fxq "$guest" "$work/log" || ! awk -v driver="$NVIDIA_DRIVER_MAJOR" '
        /^allocated root client/ { opened++ }
        /^(freed|released) root client/ { closed++ }
        /unknown ioctl rejected/ { rejected++ }
        /client lifecycle passed/ { lifecycle++ }
        /^connections=[0-9]+ slots=[0-9]+$/ {
            split($2, fields, "=")
            bounded = fields[2] > 0 && fields[2] < 64
        }
        /^SM count=/ { topology++ }
        /^graphics queries=.* status=0/ { graphics++ }
        /^user object address type=3 status=0/ { reg++ }
        /^host mmap complete/ { maps++ }
        /^host munmap complete/ { unmaps++ }
        /^register object unmapped/ { releases++ }
        /^register window closed/ { closes++ }
        /^register mapping update 1 ok=1/ { updates++ }
        /armed mapping trap/ { traps++ }
        /register fault page=/ { faults++ }
        /^allocated class 90f1 status=0/ { spaces++ }
        /^UVM register status=0/ { uvm++ }
        /^allocated class 50a0 status=0/ { reserve++ }
        /^cuInit=0$/ { initialized++ }
        /^cuDeviceGetCount=0 n=1$/ { enumerated++ }
        END { exit !(opened >= 210 && opened == closed && rejected && lifecycle && bounded &&
                     topology && graphics && reg && uvm && reserve && initialized && enumerated &&
                     maps == 3 && unmaps == 3 && releases == 3 && closes == 3 &&
                     spaces == 2 && updates == 1 && traps == (driver == 570 ? 2 : 3) && !faults) }
    ' "$work/log"; then
        cat "$work/log" >&2
        exit 1
    fi
    echo "Run $round matched GPU properties and budget and released three mappings"
done
