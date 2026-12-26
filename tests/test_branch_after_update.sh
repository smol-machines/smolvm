#!/bin/bash
# A machine made from a pack and still up when smolvm is updated keeps working
# with the new engine: it can be branched and checkpointed.
#
#   sudo SMOLVM_BIN=/path/to/new/smolvm SMOLVM_OLD_BIN=/path/to/released/smolvm \
#     tests/test_branch_after_update.sh
#
# Root on Linux with KVM: only then does each machine have a user of its own,
# which engines before 1.45.5 handed the machine's pack pointer to.
# SMOLVM_OLD_BIN is the smolvm of a released bundle. SMOLVM_TEST_IMAGE is packed.
set -euo pipefail
test "$(uname -s)" = Linux && test "$(id -u)" = 0 || { echo "needs root on Linux" >&2; exit 2; }
test -r /dev/kvm && test -w /dev/kvm
new=$(command -v "${SMOLVM_BIN:-smolvm}")
old=$(command -v "${SMOLVM_OLD_BIN:?the smolvm of a released bundle}")
image=${SMOLVM_TEST_IMAGE:-public.ecr.aws/docker/library/alpine:3.20}
root=$(mktemp -d "${SMOLVM_TEST_TMPDIR:-/var/tmp}/after-update-XXXXXX")
chmod 755 "$root"
# the engine's directories, and the registry blobs a machine is made from
export SMOLVM_DATA_DIR="$root/node"
names=()
run() { timeout 180 "$@"; }
cleanup() {
    result=$?
    trap - EXIT
    for name in "${names[@]}"; do run "$new" machine delete --name "$name" --force >/dev/null || result=1; done
    if test "$result" = 0; then rm -r -- "$root"; else echo "kept $root" >&2; fi
    echo "branch_after_update_exit=$result"
    exit "$result"
}
trap cleanup EXIT
in_image() { run "$new" machine exec --name "$1" -- sh -ec 'test -s /etc/alpine-release; cat /root/kept'; }
check() { test "$(in_image "$1")" = kept || { echo "FAIL: $1 $2" >&2; exit 1; }; echo "ok: $1 $2"; }

echo "old $("$old" --version), new $("$new" --version)"
run "$old" pack create --image "$image" -o "$root/app"
sidecar="$root/app.smolmachine"
# a machine whose pack is still there, and one whose blob is evicted later
blob="$root/sha256_$(sha256sum "$sidecar" | cut -d' ' -f1)"
cp "$sidecar" "$blob"
for name in present evicted; do
    from=$sidecar; test "$name" = present || from=$blob
    names+=("$name")
    run "$old" machine create --name "$name" --from "$from" --cpus 1 --mem 512
    run "$old" machine start --name "$name" --branchable
    run "$old" machine exec --name "$name" -- sh -ec 'echo kept > /root/kept'
done
handed=$(find "$root" -name .pack-shared ! -user root | wc -l)
echo "pointers handed to a machine's user by the old engine: $handed"
rm "$blob"

for name in present evicted; do
    run "$new" machine branch --from "$name" --name "$name-child"
    names=("$name-child" "${names[@]}")
    check "$name-child" "branched after the update"
    check "$name" "still runs after its branch"
done
run "$new" machine checkpoint --name present --output "$root/saved.checkpoint"
run "$new" machine create --name restored --from "$root/saved.checkpoint"
names=(restored "${names[@]}")
run "$new" machine start --name restored --branchable
check restored "restored from a checkpoint taken after the update"
