#!/usr/bin/env bash
# Run this on the host with a fresh directory also mounted at the server.
# The supplied command must start a fresh sandbox and wait for its exit.
set -euo pipefail
if (( $# < 2 )); then
    echo "usage: $0 FLAGS_DIR RUNNER [ARGS...]" >&2
    exit 2
fi
flags=$1
shift
[[ -d $flags ]]
for cycle in 0 1 2; do
    deadline=$((SECONDS + 480))
    while [[ ! -f $flags/$cycle.idle ]]; do
        if (( SECONDS >= deadline )); then
            echo "Timed out waiting for sleep cycle $cycle" >&2
            exit 1
        fi
        sleep 0.1
    done
    [[ ! -e $flags/$cycle.done ]]
    output=$("$@")
    printf '%s\n' "$output"
    grep -Fxq 'cache attention passed' <<<"$output"
    # Never follow guest-created links or overwrite earlier results.
    mkdir -- "$flags/$cycle.done"
done
