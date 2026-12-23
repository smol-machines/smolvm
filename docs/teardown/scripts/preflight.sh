#!/usr/bin/env bash
# Report what smolvm state exists on this host, so you know what teardown has to
# remove before you remove it. Read-only: deletes nothing, starts no VM.
#
# Output is one key=value per line. The last line is always result=ready or
# result=blocked.

set -uo pipefail

VERIFIED_VERSION="1.39.0"

emit() { printf '%s=%s\n' "$1" "$2"; }
note() { printf 'note=%s\n' "$1"; }

blocked=0

SMOLVM="${SMOLVM:-$(command -v smolvm 2>/dev/null)}"
if [ -z "$SMOLVM" ]; then
    emit smolvm_installed no
    blocked=1
else
    emit smolvm_installed yes
    version="$("$SMOLVM" --version 2>/dev/null | awk '{print $NF}')"
    emit smolvm_version "${version:-unknown}"
fi

emit verified_version "$VERIFIED_VERSION"
if [ -n "${version:-}" ] && [ "$version" != "unknown" ]; then
    if [ "$version" = "$VERIFIED_VERSION" ]; then
        emit version_status match
    else
        newest="$(printf '%s\n%s\n' "$version" "$VERIFIED_VERSION" | sort -V | tail -1)"
        if [ "$newest" = "$version" ]; then
            emit version_status newer
            note "this packet was verified on $VERIFIED_VERSION and the binary is $version; check each path below still exists before trusting a removal step"
        else
            emit version_status older
        fi
    fi
else
    emit version_status unknown
fi

kernel="$(uname -s)"
arch="$(uname -m)"
case "$arch" in aarch64|arm64) arch=aarch64 ;; esac

case "$kernel" in
    Darwin)
        emit platform "darwin-$arch"
        emit accel hvf
        if [ "$(sysctl -n kern.hv_support 2>/dev/null)" = "1" ]; then emit accel_access ok; else emit accel_access denied; fi
        data_dir="$HOME/Library/Application Support/smolvm"
        cache_dir="$HOME/Library/Caches/smolvm"
        pack_dir="$HOME/Library/Caches/smolvm-pack"
        libs_dir="$HOME/Library/Caches/smolvm-libs"
        archives_dir="$HOME/Library/Caches/smolvm-image-archives"
        emit unsupported "cuda"
        # Every path below is derived from HOME, so an install under a scratch
        # HOME (or a SMOLVM_DATA_DIR, on releases that honor it here) is
        # self-contained. On Windows HOME does not move it; SMOLVM_DATA_DIR did on v1.39.0.
        emit state_relocatable via_home
        ;;
    Linux)
        emit platform "linux-$arch"
        emit accel kvm
        if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then emit accel_access ok; else emit accel_access denied; fi
        # With SMOLVM_DATA_DIR set, smolvm runs with HOME there; otherwise XDG wins.
        data_dir="${SMOLVM_DATA_DIR:+$SMOLVM_DATA_DIR/.local/share}"
        data_dir="${data_dir:-${XDG_DATA_HOME:-$HOME/.local/share}}/smolvm"
        cache_root="${SMOLVM_DATA_DIR:+$SMOLVM_DATA_DIR/.cache}"
        cache_root="${cache_root:-${XDG_CACHE_HOME:-$HOME/.cache}}"
        cache_dir="$cache_root/smolvm"
        pack_dir="$cache_root/smolvm-pack"
        libs_dir="$cache_root/smolvm-libs"
        archives_dir="$cache_root/smolvm-image-archives"
        emit state_relocatable via_home_or_data_dir
        ;;
    *)
        emit platform "unsupported-$kernel"
        emit accel unknown
        emit accel_access unknown
        blocked=1
        note "this script covers macOS and Linux. The Windows removal sequence is references/windows.md, run there by hand on v1.39.0."
        exit_now=1
        ;;
esac

if [ "${exit_now:-0}" = "1" ]; then
    emit result blocked
    exit 0
fi

# Size of the directories named after the key, those that exist added up.
report_dir() {
    key="$1"; shift
    mb="$(du -sk "$@" 2>/dev/null | awk '{kb += $1} END {if (NR) printf "%dMB", kb/1024}')"
    emit "$key" "${mb:-absent}"
}

report_dir install_prefix "$HOME/.smolvm"
report_dir agent_rootfs   "$data_dir/agent-rootfs"
# Machines moved from the cache to the data directory in #1561. The cache keeps
# the image seeds and, until it stops, a machine that ran through the upgrade.
report_dir vm_state       "$data_dir/vms" "$cache_dir"
report_dir pack_cache     "$pack_dir"
report_dir packed_libs    "$libs_dir"
report_dir image_archives "$archives_dir"
report_dir credentials    "$HOME/.config/smolvm"

if [ -L "$HOME/.local/bin/smolvm" ]; then emit launcher_symlink present; else emit launcher_symlink absent; fi

# `_shared` is the Linux shared pack store, written by machine create --from and
# checkpoint restores. It is cache, not residue, so counting it as a leak gives
# a false positive.
emit vm_dirs "$(find "$data_dir/vms" "$cache_dir/vms" -mindepth 1 -maxdepth 1 -type d ! -name '[_.]*' ! -name checkpoint-unpack 2>/dev/null | wc -l | tr -d ' ')"
# An --oci-cache bake writes its layers to init-layers in the cache.
if [ -d "$cache_dir/init-layers" ]; then emit bake_cache_present yes; else emit bake_cache_present no; fi

if grep -qs 'smolvm' "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile" "$HOME/.config/fish/config.fish" 2>/dev/null; then
    emit path_block present
    note "the uninstaller deliberately leaves the PATH block and \$HOME/.config/smolvm; remove them by hand if you want them gone"
else
    emit path_block absent
fi

if [ "$blocked" -eq 0 ]; then emit result ready; else emit result blocked; fi
