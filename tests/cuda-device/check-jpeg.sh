#!/usr/bin/env bash
# Run the same self-contained nvJPEG executable against both GPU paths.
set -euo pipefail
cd "$(dirname "$0")"
: "${REFERENCE_RUNNER:?Set REFERENCE_RUNNER to the nvproxy probe runner}"
: "${CUDA_HOME:=/opt/cuda}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cc -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" -L"$CUDA_HOME/lib64" \
    toolkit/jpeg.c -lnvjpeg_static -lculibos -lcudart_static -lstdc++ \
    -lm -ldl -lpthread -lrt -o "$work/jpeg"
while read -r name arrow path _; do
    if [[ $name != */* && $arrow == "=>" && $path == /* ]]; then
        cp -L "$path" "$work/$name"
    fi
done < <(ldd "$work/jpeg")
"$REFERENCE_RUNNER" "$work" jpeg >"$work/ref"
if ! CUDA_TEST_CPUS=4 bash run.sh workload -v "$work:/probes:ro" -e LD_LIBRARY_PATH=/lib:/probes -- /probes/jpeg \
    >"$work/guest" 2>&1; then
    tail -40 "$work/guest" >&2
    exit 1
fi
awk -f check-release.awk "$work/guest"
for backend in ref guest; do
    awk '
        /^pixels / {
            if (NF != 4 || $2 != (n < 11 ? "host" : "device") || $3 != n % 11 ||
                length($4) != 16 || $4 ~ /[^0-9a-f]/ || (n % 11 && $4 != prev)) exit 1
            prev = $4
            n++
            print
        }
        END { if (n != 22) exit 1 }
    ' "$work/$backend" >"$work/$backend.pixels"
    awk -v backend="$backend" '/^decode_us / {print backend, $0}' "$work/$backend"
done
diff -u "$work/ref.pixels" "$work/guest.pixels"
echo "Matched 64-image JPEG batches with host and device inputs"
