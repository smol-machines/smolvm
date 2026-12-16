# Teardown on Windows

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974 x86_64,
twice, once after each pass of every packet's Windows arm, with a running and a created machine
added for step 1 each time. The sequence below ran as written: `machine delete --force --cascade`
removed both machines, step 2 found no process left, and step 3 removed `%LOCALAPPDATA%\smolvm`
(30844 MB apparent both times), `smolvm-pack` (3888 MB apparent both times), `smolvm-libs` (127
MB) and `smolvm-image-archives` (3.7 and 7.2 MB). The three checks under "Verify" returned
nothing; the name search took 131 and 127 s. Afterwards the host matched its listing from before the
runs: the same 76 entries in `%LOCALAPPDATA%`, no firewall rule or filter naming smolvm (the six
rules added during the runs name other programs), no smolvm process and the same `PATH` hashes.

**Re-run on 2026-12-04 against v1.38.3** on the same host,
twice, once after each pass of every packet's Windows arm, with a running and a created machine
added for step 1 each time. The sequence below ran as written: `machine delete --force --cascade`
removed both machines, step 2 found no process left, and step 3 removed `%LOCALAPPDATA%\smolvm`
(31979 and 31393 MB apparent), `smolvm-pack` (2471 and 3180 MB apparent), `smolvm-libs` (96 and 127
MB) and `smolvm-image-archives` (3.7 MB). The three checks under "Verify" returned nothing; the name
search took 129 and 131 s. Afterwards the host matched its listing from before the runs: the same 76
entries in `%LOCALAPPDATA%`, 735 firewall rules with no filter naming smolvm, no smolvm process and
the same `PATH` hashes.

**Re-run on 2026-12-02 against smolvm v1.38.2** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64, as the cleanup after two passes of every packet's Windows arm, with a running and a created
machine added for step 1. The sequence below ran as written: `machine delete --force --cascade`
removed a running, a created and a stopped machine, step 2 found no process left, and step 3
removed `%LOCALAPPDATA%\smolvm` (63285 MB apparent, 1012 entries), `smolvm-pack` (5576 MB
apparent), `smolvm-libs` (286 MB) and `smolvm-image-archives` (3.7 MB). The three checks under
"Verify" returned nothing; the name search took 106 s. Afterwards the host matched its listing
from before the runs: the same 76 entries in `%LOCALAPPDATA%`, 741 firewall rules with no filter
naming smolvm, no smolvm process and the same `PATH` hashes.

**Re-run on 2026-11-09 against smolvm v1.34.0** on Windows 11 Home build 10.0.26200 UBR 9711
x86_64, as the cleanup after runs of every packet's Windows arm, packs and two abandoned bakes
included. The sequence below left the host as listed before those runs: the same 72 entries in
`%LOCALAPPDATA%`, 727 firewall rules before and after with no filter naming smolvm, no smolvm
process, and the same `PATH` hashes. It removed `%LOCALAPPDATA%\smolvm` (81.5 MB),
`%LOCALAPPDATA%\smolvm-pack` (2460 MB apparent) and `%LOCALAPPDATA%\smolvm-libs` (94.8 MB).

**Run on 2026-10-03 against smolvm v1.22.2** on Windows 11 Home build 10.0.26200 UBR 9457 x86_64,
as the cleanup after runs that had created machines, packs and four abandoned `--oci-cache` bakes.
The sequence below removed everything: `%LOCALAPPDATA%\smolvm` held 291 MB at removal, no smolvm
process was left, the firewall rule count matched the one taken before those runs (715), no
firewall filter named smolvm, and the 70 entries of `%LOCALAPPDATA%` matched the listing taken
before them. The sizes quoted further down are from the first run, on v1.14.2.

**On v1.16.0 a third directory, `%LOCALAPPDATA%\smolvm-libs`, appeared once a packed stub had
run**, holding the extracted `krun.dll` and `libkrunfw.dll` (62 MB). It did not appear on v1.22.2,
where no packed stub could run. Remove it with the other two.

`scripts/preflight.sh`, `scripts/cleanup.sh` and `scripts/verify-clean.sh` are bash and do
not run here. Follow this page instead.

## Why Windows teardown matters more than elsewhere

**By default smolvm's state stays in the profile on Windows**: setting `$env:LOCALAPPDATA` moves
nothing, because smolvm resolves the known folder through the Windows API, which ignores the
variable. From v1.38.2 to v1.39.0 `SMOLVM_DATA_DIR=<root>` moved all four directories below under
`<root>\AppData\Local` (the `install` packet's `references/windows.md` has it), and on v1.38.3
and v1.39.0 `--state-dir <root>` did the same. Without it, every test run writes into the real profile and
teardown is the only way back.

**The sizes are the surprise.** `%LOCALAPPDATA%\smolvm` reached **63285 MB** apparent after two
passes of these runs on v1.38.2, and **30756 MB** in one set of runs before,
because each machine's storage and overlay images are sparse files with 20 GiB and 10 GiB
apparent size. Those runs' own working directory was 1454 MB. A user who deletes only their
working directory leaves 30 GB behind with nothing pointing at it.
`%LOCALAPPDATA%\smolvm-pack` separately reached 92 GB apparent after three `pack run`s of one
alpine pack, and held 5576 MB after two passes of the `pack` packet's runs on v1.38.2.

**A fourth directory, `%LOCALAPPDATA%\smolvm-image-archives`**, holds images fetched on the host
for a machine with no network, and local `--image` archives, from v1.23.0: it is the cache
directory's `smolvm-image-archives` that the macOS and Linux rows of `references/locations.md` name,
and on Windows the cache directory is `%LOCALAPPDATA%` (`src/data/image_source.rs:500-504` at
v1.34.0). The tested host had one from an earlier session, 29.8 MB; the runs above did not add to
it. From v1.38.2 to v1.39.0 it appeared when a machine created without `--net` first started,
3.7 MB for `alpine`.

## The sequence

On Windows there is one state tree per user and no way to scope by `HOME`, so this sequence
removes every machine in it and stops every process of that smolvm, another session's included.
Read the list in step 1 before running the rest on a shared host.

```powershell
$exe = "<the directory you unzipped>\smolvm.exe"

# 1. delete every machine (--force, and --cascade for branch sources)
& $exe machine list
& $exe machine delete --name <each> --force --cascade

# 2. stop anything still running from that smolvm.exe
Get-Process | Where-Object { $_.Path -eq (Resolve-Path $exe).Path } | Stop-Process -Force

# 3. remove the state smolvm created outside your working directory
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\smolvm"
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\smolvm-pack"   # exists once packs have run
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\smolvm-libs"   # seen on v1.16.0 once a packed stub had run
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\smolvm-image-archives"   # images fetched on the host, from v1.23.0

# 4. remove your own working directory
Remove-Item -Recurse -Force <your scratch dir>
```

The v1.22.2 run matched step 2 on any path containing `smolvm`. The exact-path form above ran on
v1.34.0 with nothing left to stop, so it has not yet been seen to stop a process.

**Through v1.34.0, a killed `--oci-cache` bake left a registered machine** named
`init-bake-<hash>-<pid>`; from v1.38.0 the bake fails in seconds and leaves none. It
appeared in `machine list` and had to be deleted like any other machine; the next bake removed the
ones 30 minutes old or older, so a run of attempts inside that window left one per attempt. On
the tested host the bake never completed at all through v1.34.0, so this was not a rare case:
the helper VM finished its pull and went idle while the host CLI waited forever for a completion
signal, and every attempt had to be killed.

## Verify, and do not skip this

```powershell
Get-Process | Where-Object { $_.Path -like '*smolvm*' }                       # expect nothing
Get-ChildItem $env:USERPROFILE,'C:\ProgramData' -Recurse -Force -Filter '*smolvm*' -EA SilentlyContinue
Get-NetFirewallApplicationFilter | Where-Object { $_.Program -like '*smolvm*' }
```

All three returned nothing after the sequence above.

## Proving a host was left clean

The method used on the tested host: record
`path|size|mtime` for `%USERPROFILE%` and `C:\ProgramData` before and after, excluding your own
working directory, then compare. `%LOCALAPPDATA%`, `%APPDATA%` and `%TEMP%` are all **inside**
`%USERPROFILE%`, so listing them separately quadruples the work for no extra coverage: the naive
version of that scan did not finish, and the de-duplicated one took 167 s for 982653 entries.
The assertion that matters is that no new entry matches `smolvm|krun|libkrunfw`.

## One more Windows process fact

The `pack run` boot path spawns a **detached** `_boot-vm` rather than forking, with
`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`. Measured on the tested host: the child survives a
real `Ctrl-C` and a kill of the CLI, holds about 365 MB, and is invisible to `machine ls`. Only
killing the child ends it, so step 2 above is not optional on Windows either.
