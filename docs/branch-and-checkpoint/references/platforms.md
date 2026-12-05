# Per-platform arms

| | macOS arm64 | Linux aarch64 | Linux x86_64 | Windows x86_64 |
|---|---|---|---|---|
| run here | every step, v1.23.0 | every step, v1.39.0, v1.18.2, and once on v1.22.2; a Mac checkpoint restored on v1.23.0 | not run | by hand, v1.39.0, v1.38.3, v1.38.2, v1.34.0 and v1.22.2 |
| `checkpoint` file without `--branchable` | works from v1.20.0, refused before | works | worked on v1.14.2 | with `--net`, 8 of 8 on v1.39.0, and 8 of 8 in the same hour as v1.38.3 wrote 4 of 8; 3 of 8 on v1.38.3 (`os error 10060` or a hang otherwise), works on v1.38.2; without it, fails (`active virtio-fs DAX mappings`); fails v1.28.1 to v1.34.0 (`os error 1784`) |
| `pause` without `--branchable` | works from v1.20.0, refused before | works | not run | with `--net`, works on v1.39.0, 26 of 26 in a loop of fresh machines and 6 of 6, on v1.38.3, 6 of 6, and on v1.38.2 but hung in 2 of 7 (#2468); without it, fails as the checkpoint; worked on v1.22.2 |
| `checkpoint --store` | works; needs `--branchable` before v1.24.0 | works (refused on v1.16.1) | not run | refused |
| branching | from a running source | from a running source (`frozen` on v1.16.1) | `running` on v1.14.2 | works on v1.39.0 with `--freeze-source` (#2545), the source staying `frozen`; fails on v1.38.0 to v1.38.3 (`create snapshot dir ... os error 3`); through v1.34.0 every branch needed `--freeze-source` and the source stayed `frozen` |
| restored disks | `.raw` files, copy-on-write on APFS; `_restore-checkpoints` from v1.22.0, `_restore-base` before | `qcow2` layers over `.smolcheckpoint-*.raw` | not run | not measured |

## macOS arm64

macOS 27.0.1, Apple M4, v1.23.0, 2026-10-04. Every script here ran end to end. A checkpoint file
and a pause do not need `--branchable` from v1.20.0, nor `--store` from v1.24.0; `branch` still does. On v1.18.2
captures of a 1 GiB alpine machine took 1 to 5 s with a source pause of 0.027 to 0.048 s.

## Linux aarch64

Lima `linux-kvm`, Ubuntu 24.04, kernel 6.8.0-139-generic, nested virtualisation, v1.18.2,
2026-09-24, and once on v1.22.2 on 2026-10-03. Every script here ran end to end at 1024 MiB. Two things changed from v1.16.1, both
for the better: `--store` works, where v1.16.1 refused it with `this machine's runtime does not
support incremental checkpoint streaming`, and a batch branch leaves the source running, where
v1.16.1 froze it (#1327). On both dates that Lima host could not boot guests above 2048 MiB
inside smolvm's 30 s readiness window, for host reasons the `install` packet records, which is why
every machine here is 1024 MiB. On v1.23.0, 2026-10-04, a checkpoint file taken on the Mac
restored and resumed here with its RAM counter running on from where it was captured; `SKILL.md`,
"Re-verified on v1.23.0", has the run.

## Linux x86_64

Every script ran on v1.39.4, twice, on an A10 host, 2026-12-05, as on Linux aarch64: the schedule
kept 4 of 4, the restores brought back the generation asked for, and a paused machine resumed
where it stopped. On v1.14.2 a run there checkpointed an ordinary machine and left a branch source
running.

## Windows x86_64

Run by hand on 2026-12-04 on v1.39.0, the same host, twice, and in a comparison against v1.38.3
in the same hour. **A branch can be made again**: `machine branch --freeze-source` from a running
`--branchable` source worked 4 times of 4, in 0.6 to 1.0 s (#2545), each child started with the
source's RAM token, and the source stayed `frozen`, an `exec` on it answering `machine '...' is
frozen as a reusable fork base`. `branch` without `--freeze-source` is still refused with
`Windows currently requires --freeze-source`, and `--store` as below. The rest:

- **A checkpoint of a machine started with `--net` and without `--branchable` wrote its file 8
  times in 8** in the two runs, 61 to 64 MiB in 20.7 to 31.3 s. In a comparison on this host in
  one hour, eight tries of each release interleaved, each under its own data directory, v1.39.0
  wrote 8 of 8 (19.8 to 23 s, each restored with the source's RAM token) and v1.38.3 wrote 4 of 8:
  three failed after 30 s with `os error 10060` and one was still running at the 180 s cap. So the
  drop below is v1.38.3's, and v1.39.0 does not have it.
- **With `--branchable`, 8 of 8**: 62 to 66 MiB in 20.4 to 26.4 s. Every file either mode wrote
  restored with `machine create --from`, started and read the source's RAM token and `SETUP_DONE`,
  14 of 14.
- **`pause` of a machine started with `--net` and without `--branchable` worked 26 of 26** in a
  loop of fresh machines, in 25.8 to 46.1 s (median 28.7), each `resume` in 13.9 to 25.6 s and an
  `exec` after it, and 6 of 6 in the two runs, in 22.3 to 27.3 s.
- **Without `--net`**, `checkpoint` and `pause` both still fail in under a second with the DAX
  error, and the machine keeps running.
- A pause of a restored machine took 29.2 and 24.5 s; `machine start` on it answered `machine has
  saved execution; use resume`, and `resume` brought the counter on.

So on v1.39.0 a checkpoint with or without `--branchable` wrote its file every time here; still
check that the file exists before relying on it.

Run by hand on 2026-12-04 on v1.38.3, the same host, twice, with six more checkpoint tries in
each run. **A branch still cannot be made**: `machine branch --freeze-source` failed with the same
`os error 3`, 4 times of 4, and `src/agent/fork.rs` and `src/nofollow.rs` are the same at v1.38.3.
#2545, merged on 2026-12-04 after v1.38.3, makes the Windows `pin_dir` report a missing directory
as the Unix one does; no release carries it yet. `branch` without `--freeze-source` and `--store`
were refused with the messages below. The rest:

- **A checkpoint of a machine started with `--net` and without `--branchable` wrote its file 3
  times in 8**, where v1.38.2 wrote it 3 of 3. Twice it failed after 30 s with `os error 10060`
  (`A connection attempt failed because the connected party did not properly respond ...`), twice
  it was still running at a 180 s cap, and once, straight after the start, it answered `machine
  '...' must be running`. Each file it did write was 61 to 63 MiB, in 18.5 to 23 s with a 0.7 s
  source pause. Run again the same day on the same host, v1.38.2 wrote all six of the same tries,
  three without `--branchable` and three with, and each restored, so the failures look new in
  v1.38.3.
- **With `--branchable`, 6 of 8**: 61 to 65 MiB in 19.5 to 30 s with a 0.9 to 1.3 s source pause;
  one failed after 30 s with `os error 10060` and one was still running at 180 s. Every file
  either mode wrote restored with `machine create --from`, started and read the source's RAM token
  and `SETUP_DONE`, 9 of 9.
- **`pause` of a machine started with `--net` and without `--branchable` worked 6 of 6**, in 20 to
  34 s, and `resume` in 9 to 17 s brought the RAM counter on. #2468 is still open.
- **Without `--net`**, `checkpoint` and `pause` both still fail in under a second with the DAX
  error, and the machine keeps running.
- A pause of a restored machine took 31 and 22 s; `machine start` on it answered `machine has
  saved execution; use resume`, and `resume` brought the counter on.

So on v1.38.3 take a checkpoint from a machine started with `--net` and `--branchable`, and check
that the file exists before relying on it.

Run by hand on 2026-12-02 on v1.38.2, Windows 11 Home build 10.0.26300 UBR 9974, three passes,
PowerShell driving the CLI through `Start-Process`. **A branch cannot be made there.** `machine
branch --freeze-source` fails at once, on a running branchable source, every time:

```
Error: agent operation failed: create snapshot dir: The system cannot find the path specified. (os error 3)
```

The same branch on v1.38.0 fails the same way; v1.37.7 failed differently on that host, with `os
error 1920` booting the child, and v1.34.0 made the branch. `pin_machine_subdir` creates a
machine's snapshot folder only when pinning it answers `NotFound` (`src/agent/fork.rs:65-82` at
v1.38.2), and on Windows `pin_dir` returns the path without opening it
(`src/nofollow.rs:376-386`), so the folder is never made and creating the snapshot directory
inside it fails. That pin arrived with #2504, first
in v1.38.0, and upstream main at 064dccc5 has the same code. `branch` without `--freeze-source` is
still refused with `Windows currently requires --freeze-source`, and `--store` with `this machine's
runtime does not support incremental checkpoint streaming`.

The rest:

- **A machine started with `--net` and without `--branchable` checkpoints and pauses again**: a
  file of 62 to 64 MiB in about 22 s with a 0.6 to 0.8 s source pause, three times out of three,
  and `pause` in 19.5 to 24 s with `resume` bringing the RAM counter on, 5 times. In the other 2 of
  7 tries `pause` hung past a 150 s cap and left the machine `running` (#2468).
- **Without `--net`**, `checkpoint` and `pause` both fail in under a second and the machine keeps
  running: `fs: Windows checkpoint cannot capture active virtio-fs DAX mappings`.
- **With `--branchable`**, a checkpoint file wrote 62 to 63 MiB with a 0.8 to 1.2 s source pause in
  3 of 5 tries; one hung past a 180 s cap, and one, started straight after the machine, answered
  `machine 'smolskill-src' must be running` while `machine list` showed it running. Each of the
  three files restored with `machine create --from`, started and read the source's RAM token and
  `SETUP_DONE`. A pause of the restored machine took 25.5 s, `machine start` on it answered
  `machine has saved execution; use resume`, and `resume` brought the counter on.

So on v1.38.2 `scripts/checkpoint.sh` cannot run there, a batch of branches cannot be made, and a
checkpoint to a file works best from a machine with `--net` that has been up a few seconds.

On 2026-11-09, on v1.34.0, Windows 11 Home build 10.0.26200 UBR 9711, PowerShell
driving the CLI through `Start-Process`. **A machine started without `--branchable` can no longer
be checkpointed or paused there.** Both fail in under 4 s and the machine keeps running:

```
Error: agent operation failed: checkpoint machine: libkrun save failed: ERR EIO capture VM: VM
snapshot/restore failed: guest-memory dump: The supplied user buffer is not valid for the
requested operation. (os error 1784)
```

On the same host, the same `checkpoint --output` of a machine started without the flag wrote a
57 to 60 MiB file on v1.22.2, v1.25.1, v1.25.4, v1.26.1, v1.27.3, v1.27.4 and v1.28.0, and failed
this way on v1.28.1, v1.31.5, v1.33.0 and v1.34.0. v1.28.1's one libkrun change reserves the
virtio-fs DAX windows instead of committing them on Windows. **Start the machine with
`--branchable`**, which every script here does: then a checkpoint file wrote 48 MiB with a 2.2 s
source pause, `pause` took 30 s, `machine resume` (not `start`, which answers `machine has saved
execution; use resume`) brought it back with its RAM counter continued (4 before, 6 after, 8 two
seconds later), and a restore with `machine create --from` carried the source's RAM token. The
rest read as on v1.22.2: `--store` refused with the message below, every branch refused without
`--freeze-source`, each child reading the source's RAM token, the source `frozen` and `exec` on it
refused.

On 2026-10-03, on v1.22.2, Windows 11 Home build 10.0.26200 UBR 9457, PowerShell driving the CLI through
`Start-Process` so `machine start` and `machine branch` returned. A checkpoint file of a machine
started without `--branchable` wrote 57 MiB in 43 s with a 3.4 s source pause, and `pause` and
`resume` worked without it; with `--branchable`, a RAM counter read 52 before a pause and 56 after
the resume. `--store` is refused: `incremental checkpoint: this machine's runtime does not support
incremental checkpoint streaming; restart it with an updated libkrun, or omit --store for a
standalone checkpoint`. `branch` without `--freeze-source` is refused with `Windows currently
requires --freeze-source; source continuation after a branch is not implemented`, for the first
branch and for every later one; with it each child read the source's RAM token, the source was
listed `frozen`, and `exec` on it was refused. A checkpoint file restored with `machine create
--from` and started. So `scripts/checkpoint.sh`, which uses `--store`, cannot run there, and a batch
branch needs the flag on every call.
