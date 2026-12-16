# Throwaway machines on Windows

## Contents

- What was verified
- On v1.39.0 the offline shape runs
- On v1.38.3
- On v1.38.2
- On v1.34.0
- On v1.22.2
- Why the offline shape was unavailable through v1.38.3
- What a Windows run had to do through v1.38.3
- The reaper on Windows

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64, in an elevated session, twice; the section "On v1.39.0 the offline shape runs" below has
that run, "On v1.38.3" the one before it the same day, and "On v1.38.2", "On v1.34.0" and "On v1.22.2" the ones before it. The rest of this page
is the **2026-09-11 run against v1.14.6** on build 10.0.26200.0 UBR 9445, also elevated. The host mount, the artifact-out directory and the network-off
refusal all behaved as recorded below; through v1.38.3 the bake never produced a cache. The transcripts below
are from the earlier v1.14.2 run except where a v1.14.6 line is quoted. `scripts/*.sh` are
bash and do not run here.

## What was verified

The read-only mount, the artifact-out directory and the network-off refusal all behave as on Unix.

```powershell
& $exe machine run --net --mem 2048 --image python:3.12-alpine `
    -v "$W\repo:/workspace:ro" -v "$W\out:/out" `
    -- sh -c 'python3 /workspace/calc.py > /out/result.txt; touch /workspace/EVIL 2>/dev/null && echo WS_WRITABLE || echo ws_blocked'
```

```
ws_blocked
host result.txt : 42
EVIL in repo    : False
```

The run took 5.8 s. Windows host paths work directly in `-v` (`C:\...\repo:/workspace:ro`),
including from a 237-character directory.

The same shape ran again on v1.14.6, asserting the mount with a marker of that run's own,
`SANDBOX_MOUNT_OK`, rather than a timing:

```
SANDBOX_MOUNT_OK
elapsed s : 9.7
```

A network-off run refuses to pull and prints the same hint as Unix, on v1.14.6 as before:

```
Error: fetching manifest docker.io/library/python:3.12-alpine: ... network is unreachable
Hint: networking is disabled. Add --net to enable image pulls:
  smolvm machine run --net --image python:3.12-alpine ...
```

## On v1.39.0 the offline shape runs

- **The bake finishes.** `bake.sh`'s line, `machine run --mem 2048 --net --oci-cache --image
  python:3.12-alpine -- true`, printed `baked in 11s` and `baked in 18s` in the first run and
  `baked in 11s` in the second, and left no `init-bake-*` machine (#2541 finds the sidecar by
  pack's naming rule, `.exe` on Windows). A run on the cached image printed `Using cached image 481a6b05b23a80b2
  (host cache hit; no pull)` and started in 2.2 s.
- **`run.sh`'s offline line works**, by hand, twice: no `--net`, `SMOLVM_IMAGE_SEEDS=0`,
  the repo read-only and the output directory writable:

  ```powershell
  $env:SMOLVM_IMAGE_SEEDS = '0'
  & $exe machine run --mem 2048 --oci-cache --image python:3.12-alpine `
      -v "$W\repo:/workspace:ro" -v "$W\out:/out" `
      -- sh -c 'python3 /workspace/calc.py > /out/result.txt; touch /workspace/EVIL 2>/dev/null && echo WS_WRITABLE || echo ws_blocked; wget -q -T 5 -O /dev/null http://example.com && echo NET_OPEN || echo net_blocked'
  ```

  ```
  Using cached image 481a6b05b23a80b2 (host cache hit; no pull)
  ws_blocked
  net_blocked
  host result.txt : 42
  EVIL in repo    : False
  ```

  Each took 7 s. A second offline run, `python3 -c 'print(7*6)'`, took 1.6 and 1.9 s.
- **The mount, the artifact directory and the network-off refusal held** as on v1.38.3: the
  network-on command above printed `ws_blocked` in 5.2 and 4.2 s, the host's `result.txt` read
  `42`, and a run without `--net` and without `--oci-cache` still stopped at the pull with the same
  hint after 22.7 and 22.1 s.
- **A plain foreground `machine run` still leaves its VM running when the CLI is killed**, listed
  as `vm-<id> running (eph)`, in both runs, and `machine stop` on that name ended it.

## On v1.38.3

- **The mount, the artifact directory and the network-off refusal held**, in both runs: the
  command above printed `ws_blocked` in 5.4 and 4.1 s, the host's `result.txt` read `42`, there was
  no `EVIL` in the repo, and a run without `--net` stopped at the pull with the same hint.
- **The bake still fails** with `bake did not produce ...\layer.smolmachine`, in 13 to 17 s, three
  times: with no mount in both runs, and with a `:ro` mount in the first. In the second run the
  mounted bake stopped earlier, at Docker Hub's anonymous pull limit (`TOOMANYREQUESTS`), so it
  says nothing about the bake. No `init-bake-*` machine was left listed. #2541, merged on
  2026-12-04 after v1.38.3, makes the bake look for the sidecar by pack's naming rule, `.exe` on
  Windows; no release carries it yet, so the offline shape is still unavailable on v1.38.3.
- **A plain foreground `machine run` still leaves its VM running when the CLI is killed**, listed
  as `vm-<id> running (eph)`, in both runs, and `machine stop` on that name ended its `_boot-vm`.

## On v1.38.2

- **The mount, the artifact directory and the network-off refusal held**, in both runs: the
  command above printed `ws_blocked` in 4.7 and 6.2 s, the host's `result.txt` read `42`, there was
  no `EVIL` in the repo, and a run without `--net` stopped at the pull with the same hint.
- **The bake now fails in about 12 s instead of hanging.** With no mount, and again with a `:ro`
  mount, `--oci-cache` printed `pulling image and running init...` and `snapshotting...`, then:

  ```
  Error: config operation failed: init-layer cache: bake did not produce
  C:\Users\<user>\AppData\Local\smolvm\init-layers\.staging-481a6b05b23a80b2-<pid>\layer.smolmachine
  ```

  No `init-bake-*` machine was left listed. The bake packs its helper with `pack create -o
  <staging>\layer` and then looks for `layer.smolmachine` (`src/cli/machine.rs:1437-1438` and
  `1549-1552` at v1.38.2), while on Windows `pack create` appends `.exe` and writes
  `layer.exe.smolmachine` from v1.38.0 (#2485, `stub_output_path` in `src/cli/pack.rs` at
  v1.38.2). v1.38.0 fails the same way. So the offline shape is still unavailable, now with an
  error rather than a hang.
- **A plain foreground `machine run` still leaves its VM running when the CLI is killed**, listed
  as `vm-<id> running (eph)`, in both runs. `machine stop` on that name now ended its `_boot-vm`
  process as well, so nothing had to be ended by process id.

## On v1.34.0

- **The mount, the artifact directory and the network-off refusal held.** The command above
  printed `ws_blocked` in 5.0 s, the host's `result.txt` read `42`, and there was no `EVIL` in the
  repo. A run without `--net` stopped at the pull with `network is unreachable` and the same hint.
- **The bake still never completes.** With no mount, and again with a `:ro` mount, `--oci-cache`
  stayed on `Caching image 481a6b05b23a80b2 (one-time; reused on later runs)` until the five
  minute cap, and each left an `init-bake-481a6b05b23a80b2-<pid>` machine `running` at 8192 MiB
  until deleted.
- **A plain foreground `machine run` still leaves its VM running when the CLI is killed.** Its
  `_boot-vm` child was alive 10 s later and the machine was listed as `vm-<id> running (eph)`.
  `machine stop` and `machine delete --force` on that name both succeeded, and the `_boot-vm`
  process was still alive when they returned, so it was ended by its process id. Ctrl-C was not
  delivered this time.

## On v1.22.2

Run 2026-10-03 PT from the published zip.

- **The mount, the artifact directory and the network-off refusal held.** The command above
  printed `ws_blocked`, the host's `result.txt` read `42`, and there was no `EVIL` in the repo. A
  run without `--net` stopped at the pull with `dial udp 1.1.1.1:53: connect: network is
  unreachable` and the same hint. Windows on v1.22.2 has no image seed, so the image is pulled in
  the guest and a run without network cannot start.
- **The bake still never completes.** Four shapes, each capped at five minutes, all stalled on
  `Caching image <hash>` or `Baking init layer ...`: no mount and no `init`, a `:ro` mount, `--init
  true`, and both. Each left an `init-bake-<hash>-<pid>` machine listed as `running` at 8192 MiB,
  four at once until deleted.
- **A plain foreground `machine run` leaves its VM running when interrupted.** With a real Ctrl-C
  delivered to the CLI's console, and again with the CLI killed, the CLI exited and its `_boot-vm`
  was alive 10 s later, listed as `vm-<id> running (eph)`. `machine stop --name vm-<id>` ended it,
  and the entry stayed as `stopped (eph)` until `machine delete --name vm-<id> --force`.

## Why the offline shape was unavailable through v1.38.3

**Through v1.38.3 the `--oci-cache` bake never produced a cache on Windows.** From v1.38.0 it fails at the
snapshot, above. Through v1.34.0 it stalled at the same line, as on v1.14.6. Capped at ten minutes on the 2026-09-11 run and killed there:

```
Caching image 6e96a1a9683d8fb2 (one-time; reused on later runs)
  pulling image and running init...
```

Probed while hanging, the bake's helper VM is running and healthy: `PID 1 /run/smolvm/init
container-init` and nothing else, working egress, and 20.9 MB of pulled layers already on its
storage disk. So the guest finished the pull and went idle while the host CLI waits for a
completion signal that never arrives. Host-side `RUST_LOG=debug` shows the manifest resolved and
then nothing.

This is a host and guest completion-handshake problem, not a pull problem, not a network problem
and **not the macOS abort in #1192**: the Windows pack-run boot spawns a detached `_boot-vm` rather
than forking in-process, so the Objective-C fork-safety abort cannot apply here.

**Through v1.34.0, every killed bake left a registered `init-bake-<hash>-<pid>` machine.** It appears in
`machine list` and has to be deleted like any other machine; the next bake removes the ones 30
minutes old or older, so a run of attempts inside that window leaves one per attempt. The v1.14.6
run left `init-bake-6e96a1a9683d8fb2-8648` behind exactly this way.

## What a Windows run had to do through v1.38.3

Use `--net` with an egress policy rather than the offline pattern, and say plainly that it is the
weaker isolation: the workload has network for the whole run. That is the same trade as the
network-on route in `references/macos.md`, for a different underlying reason.

## The reaper on Windows

**Key on every `_boot-vm` process the script started, not only the pack-run path.**

The `pack run` path spawns a detached `_boot-vm` with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`,
and measured on the tested host, that child survives a real Ctrl-C and a kill of the CLI: about
365 MB, invisible to `machine ls`. Only killing the child ends it.

The plain foreground `machine run` orphans too, measured on v1.22.2 and again on v1.38.2,
v1.38.3 and v1.39.0 above: the source has no parent-death arming on Windows, the watchdog is Unix-only and the plain `_boot-vm` spawn is also
detached. Unlike the pack-run child, it stays in `machine list` as `running (eph)`. So a Windows
port of `scripts/cleanup.sh` should reap every VM process it started rather than only the ones from
the cached route, which is the opposite of the Linux split in `references/traps.md`.
