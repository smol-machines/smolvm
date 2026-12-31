#!/usr/bin/env bash
# Compare two successful diffusion.py runs with matching model and libraries.
set -euo pipefail
if [[ $# != 4 ]]; then
    echo "usage: $0 REF_LOG VM_LOG REF_DIR VM_DIR" >&2
    exit 2
fi
[[ ! "$3" -ef "$4" ]] || { echo "Use separate output directories" >&2; exit 1; }
summary() {
    awk '
        BEGIN { n = 0 }
        function positive(v) { return v ~ /^[0-9]+([.][0-9]+)?$/ && v > 0 }
        /^cuDNN [1-9][0-9]* GPU .+/ { devices++; device = $0 }
        /^load_s / { loads++; load = $2 }
        /^request / {
            if ($2 != n || $3 != "seconds" || !positive($4) || NF != 4) bad = 1
            t[n++] = $4
        }
        END {
            if (bad || n != 5 || devices != 1 || loads != 1 || !positive(load)) exit 1
            print device
            for (i = 1; i < 4; i++)
                for (j = i+1; j <= 4; j++)
                    if (t[i] > t[j]) { tmp = t[i]; t[i] = t[j]; t[j] = tmp }
            printf "load_s=%.3f first_s=%.3f warm_median_ms=%.1f\n", load, t[0], 500*(t[2]+t[3])
        }
    ' "$1"
}
reference=$(summary "$1")
guest=$(summary "$2")
[[ ${reference%%$'\n'*} == "${guest%%$'\n'*}" ]] || { echo "GPU or cuDNN mismatch" >&2; exit 1; }
for i in {0..4}; do
    file="image-$i.png"
    [[ -s "$3/$file" && -s "$4/$file" && ! "$3/$file" -ef "$4/$file" ]]
    cmp "$3/$file" "$4/$file"
done
cmp "$3/image-0.png" "$3/image-1.png"
for i in 2 3 4; do
    for ((j=1; j<i; j++)); do
        if cmp -s "$3/image-$j.png" "$3/image-$i.png"; then
            echo "Unexpected identical output for requests $j and $i" >&2
            exit 1
        fi
    done
done
echo "Matched all five images and repeated seed"
echo "nvproxy ${reference#*$'\n'}"
echo "smolvm  ${guest#*$'\n'}"
