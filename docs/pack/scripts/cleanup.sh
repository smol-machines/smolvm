#!/usr/bin/env bash
# Delete the machines this packet's scripts created, then prove the host is clean.
#
# Only machines recorded in the state file are deleted, with --cascade, so any
# machine branched from one of them goes too, whatever its name. Any other
# machine, yours or another session's, is never deleted. Scripts record a name
# by calling: cleanup.sh --record <name>
#
# usage: cleanup.sh [--record <name>] [--reap] [--purge] [--artifacts <stub>...]
#   --record <name>     add a machine name to the state file and exit
#   --reap              kill every VM process under this HOME; run without it first
#   --purge             also remove the state file once none of its machines is listed
#   --artifacts <stub>  also remove that stub and its .smolmachine sidecar; last
#
# `pack run` takes the forked boot path, and before v1.20.2 a cancelled run left
# a VM the CLI cannot see. The process scan below catches both shapes, which is
# why this script and not Ctrl-C is the way to stop one on those releases.

set -uo pipefail

PACKET="pack"
PREFIX="smolskill-"

SMOLVM="${SMOLVM:-$(command -v smolvm 2>/dev/null)}"
STATE_DIR="${SMOLVM_SKILL_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/smolvm-skills}"
STATE_FILE="$STATE_DIR/$PACKET.machines"

reap=0
purge=0
while [ $# -gt 0 ]; do
    case "$1" in
        --record)
            mkdir -p "$STATE_DIR"
            printf '%s\n' "$2" >> "$STATE_FILE"
            exit 0
            ;;
        --reap)  reap=1 ;;
        --purge) purge=1 ;;
        --artifacts) shift; break ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

if [ -z "$SMOLVM" ]; then
    printf 'smolvm not found; set SMOLVM to its path\n' >&2
    exit 2
fi

# Machines live in the data directory. Releases before #1561 kept them in the
# cache, and one that runs through the upgrade stays there until it stops, so
# both are read. With SMOLVM_DATA_DIR set, smolvm runs with HOME there on Linux.
case "$(uname -s)" in
    Darwin) VMS_DIR="$HOME/Library/Application Support/smolvm/vms"
            OLD_VMS_DIR="$HOME/Library/Caches/smolvm/vms" ;;
    *)      data_root="${SMOLVM_DATA_DIR:+$SMOLVM_DATA_DIR/.local/share}"
            VMS_DIR="${data_root:-${XDG_DATA_HOME:-$HOME/.local/share}}/smolvm/vms"
            cache_root="${SMOLVM_DATA_DIR:+$SMOLVM_DATA_DIR/.cache}"
            OLD_VMS_DIR="${cache_root:-${XDG_CACHE_HOME:-$HOME/.cache}}/smolvm/vms" ;;
esac
OLD_VMS_DIR="${SMOLVM_VMS_DIR:-$OLD_VMS_DIR}"
VMS_DIR="${SMOLVM_VMS_DIR:-$VMS_DIR}"
SMOLVM_PREFIX="${SMOLVM_PREFIX:-$HOME/.smolvm}"
if [ -n "${SMOLVM:-}" ]; then
    case "$(readlink "$SMOLVM" 2>/dev/null || printf '%s' "$SMOLVM")" in
        "$SMOLVM_PREFIX"/*) ;;
        *) printf 'note=%s is not under %s, so the process scan cannot see its forked VMs (all of its VMs on macOS); set SMOLVM_PREFIX to its directory\n' "$SMOLVM" "$SMOLVM_PREFIX" ;;
    esac
fi

# List this HOME's VM processes as "pid marker". The plain run path execs a
# `_boot-vm` child that carries its boot config; the pack-run path forks one that
# carries none. Linux names both `libkrun VM`, or `VM:<hostname>` when HOSTNAME
# is exported; on macOS the executable path and the parent chain scope the
# search. The teardown packet's traps have the why.
list_vm_processes() {
    case "$(uname -s)" in
        Linux)
            for p in /proc/[0-9]*; do
                case "$(cat "$p/comm" 2>/dev/null)" in "libkrun VM"|VM:*) ;; *) continue ;; esac
                pid="${p#/proc/}"
                cfg="$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | sed -n '3p')"
                case "$cfg" in
                    "$VMS_DIR"/*|"$OLD_VMS_DIR"/*) printf '%s %s\n' "$pid" "$cfg"; continue ;;
                esac
                case "$(readlink "$p/exe" 2>/dev/null)" in
                    "$SMOLVM_PREFIX"/*) printf '%s forked-under %s\n' "$pid" "$SMOLVM_PREFIX" ;;
                esac
            done
            ;;
        Darwin)
            # shellcheck disable=SC2009  # pgrep -f would match this script.
            procs="$(ps -axo pid=,ppid=,command= 2>/dev/null)"
            printf '%s\n' "$procs" | while read -r pid ppid rest; do
                case "$rest" in "$SMOLVM_PREFIX"/smolvm-bin*) ;; *) continue ;; esac
                case "$rest" in
                    *" _boot-vm-owned "*) cfg="${rest#* _boot-vm-owned }"; printf '%s %s\n' "$pid" "${cfg% *}"; continue ;;
                    *" _boot-vm "*) printf '%s %s\n' "$pid" "${rest#* _boot-vm }"; continue ;;
                esac
                # An orphan counts only if it is a run; a fork has its parent's command line.
                if [ "$ppid" = 1 ]; then
                    case "$rest" in
                        *" machine run "*|*" vm run "*|*" pack run "*)
                            printf '%s orphaned-under %s\n' "$pid" "$SMOLVM_PREFIX" ;;
                    esac
                else
                    parent="$(printf '%s\n' "$procs" | while read -r q qp qrest; do [ "$q" = "$ppid" ] && { printf '%s' "$qrest"; break; }; done)"
                    [ "$parent" = "$rest" ] && printf '%s forked-under %s\n' "$pid" "$SMOLVM_PREFIX"
                fi
            done
            ;;
    esac
}

# 1. Delete recorded machines. Without --force a delete prompts and defaults to
# No; --cascade removes branch children, which otherwise block it.
if [ -s "$STATE_FILE" ]; then
    while read -r name; do
        [ -n "$name" ] || continue
        case "$name" in "$PREFIX"*) ;; *)
            printf 'skipping %s: not created by this packet (no %s prefix)\n' "$name" "$PREFIX"
            continue ;;
        esac
        # Reclaim this machine's cached layers while it still exists. The bare
        # `smolvm machine prune` is rejected on this release:
        #     Usage: smolvm machine prune --name <NAME>
        "$SMOLVM" machine prune --name "$name" 2>&1 | sed 's/^/  /'
        # Only names still listed: a second stop of a missing name leaves a
        # directory that reads as a leak. The list is read first because grep -q
        # under pipefail can fail the pipeline and skip a listed machine.
        listed="$("$SMOLVM" machine list </dev/null 2>/dev/null | awk 'NR>2{print $1}')"
        grep -qx -- "$name" <<<"$listed" || continue
        "$SMOLVM" machine stop   --name "$name" </dev/null >/dev/null 2>&1
        "$SMOLVM" machine delete --name "$name" --force --cascade </dev/null 2>&1 | sed 's/^/  /'
    done < "$STATE_FILE"
fi

# 1b. Remove the artifacts named on the command line, left in "$@" by the
# argument loop. A stub and its sidecar are two files and the sidecar is the
# large one.
for a in "$@"; do
    for f in "$a" "$a.smolmachine"; do
        [ -f "$f" ] && rm -f "$f" && printf 'removed=%s\n' "$f"
    done
done

# 1c. Reclaim pack caches beyond the five most recently used (pack prune's
# default). `pack prune` takes no required argument; the machine form does, and
# a bare `smolvm machine prune` is rejected outright on this release:
#     Usage: smolvm machine prune --name <NAME>
if [ -n "$SMOLVM" ]; then
    "$SMOLVM" pack prune 2>&1 | sed 's/^/  /'
fi

# 2. An ephemeral machine's entry retires after its run returns: poll, 20 s at
# most, until no recorded name is listed. A list that fails counts as remaining.
printf 'waiting=up to 20s for ephemeral entries to retire before asserting\n'
ours_listed() {
    listing="$("$SMOLVM" machine list </dev/null 2>&1)" || { printf 'machine list failed: %s\n' "$listing"; return; }
    [ -s "$STATE_FILE" ] || return
    awk 'NR>2{print $1}' <<<"$listing" | grep -xF -f <(grep "^$PREFIX" "$STATE_FILE")
}
waited=0
ours="$(ours_listed)"
while [ -n "$ours" ] && [ "$waited" -lt 20 ]; do
    sleep 1; waited=$((waited + 1))
    ours="$(ours_listed)"
done
printf 'waited=%ss\n' "$waited"

# 3. Assert the value, not the exit code. Other machines are not this packet's
# to delete, and do not keep its state file.
if [ -n "$ours" ]; then
    printf 'machines=remaining\n'
    printf '%s\n' "$ours" | sed 's/^/  /'
else
    printf 'machines=clean\n'
    [ "$purge" -eq 1 ] && rm -f "$STATE_FILE"
    others="$("$SMOLVM" machine list </dev/null 2>&1 | awk 'NR>2')"
    if [ -n "$others" ]; then
        printf 'other_machines=left as they are\n'
        printf '%s\n' "$others" | sed 's/^/  /'
        printf 'note=this packet did not create these, so it will not delete them. By name:\n'
        printf '  smolvm machine stop --name <NAME> && smolvm machine delete --name <NAME> --force\n'
        printf '  add --cascade for a machine that was branched from another\n'
    fi
fi

# 4. Report VM processes under this HOME's state, such as a killed wrapper's.
# With --reap every one is killed, including a machine another packet kept.
found=0
while read -r pid cfg; do
    [ -n "$pid" ] || continue
    found=1
    printf 'vm_process=%s config=%s\n' "$pid" "$cfg"
    if [ "$reap" -eq 1 ]; then
        kill -9 "$pid" 2>/dev/null && printf '  killed %s\n' "$pid"
    fi
done <<EOF
$(list_vm_processes)
EOF

if [ "$found" -eq 0 ]; then
    printf 'vm_processes=none\n'
elif [ "$reap" -eq 0 ]; then
    printf 'rerun with --reap to kill them\n'
fi
