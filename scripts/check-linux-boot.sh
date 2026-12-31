#!/usr/bin/env bash
# Start a machine with a Linux bundle and run a command in it.
#
#   check-linux-boot.sh path/to/smolvm
#
# The x86-64 bundle carries a guest kernel built with the bundle itself, so
# nothing before this has booted it.
set -euo pipefail
smolvm="${1:?usage: check-linux-boot.sh path/to/smolvm}"
"$smolvm" --version
out="$(timeout 120 "$smolvm" machine run -- echo booted)"
if [[ "$out" != booted ]]; then
    echo "ERROR: expected 'booted', got: $out" >&2
    exit 1
fi
timeout 120 "$smolvm" machine run -- uname -a
