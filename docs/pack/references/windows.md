# Packing on Windows

## Contents

- On v1.39.0 and v1.38.3 nothing on this page changed
- On v1.38.2 the stub is named `.exe` for you
- On v1.34.0 artifacts run again
- From v1.18.2 to v1.22.2 an artifact could not be run here
- What was verified
- `--from-vm` works here, and the marker proves it
- Through v1.37.7 the stub was written without `.exe`
- An artifact built for another architecture is refused by Windows, not by smolvm
- The template requirement the caveats describe is already satisfied
- The trap that makes `pack run` look broken
- What was never run here

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64 (Intel Core Ultra 9 185H, 31.6 GB), in an elevated session, twice, as against v1.38.3 the
same day; the next section has both runs, the one after it the 2026-12-02 run against v1.38.2 on the same host, and the one after
that the 2026-11-09 run against v1.34.0 on build 10.0.26200 UBR 9711.
"What was verified" is from the earlier v1.14.2 run on the same host, and its image path and sizes
were not measured again. The sections after it are the **2026-09-11 run against v1.14.6** on
Windows 11 Home build 10.0.26200.0 UBR 9445. `scripts/*.sh` are bash and do not run there, so
every command below was issued by hand from PowerShell.

## On v1.39.0 and v1.38.3 nothing on this page changed

On v1.39.0 every line of the v1.38.3 transcript below read the same, in both runs; the second
run's `pack create` took 9.1 s for a 51954539-byte `wpack.exe`, `named.exe run` 5.7 s, and
`single.exe` was 73169190 bytes. The pack cache held 2482 and 3175.4 MB after each run.

On v1.38.3 every way of running an artifact worked as on v1.38.2, in both runs; the second run's
numbers:

```
pack create --image alpine --output wpack      8.0 s, wpack.exe 51828600 bytes, wpack.exe.smolmachine 20730988
pack run --sidecar wpack.exe.smolmachine -- sh -c "echo PACK_RUN_OK"   PACK_RUN_OK, 3.4 s
wpack run -- sh -c "echo STUB_NOEXT_OK"   (from cmd, which finds wpack.exe)   STUB_NOEXT_OK
named.exe run -- sh -c "echo STUB_RUN_OK; uname -sr"                    STUB_RUN_OK, Linux 6.18.60, 5.8 s
machine create --from wpack.exe.smolmachine, start, exec                FROM_PACK_OK, x86_64
pack create --from-vm (stopped source), then pvm.exe run -- cat /root/marker.txt   FROMVM_MARKER_1204
pack create --single-file --output single.exe, then single.exe run      SINGLE_OK, 72466736 bytes, no sidecar
```

`--output wpack` still writes `wpack.exe` and `wpack.exe.smolmachine`, `p.exe -- sh -c ...` and a
`--from-vm` pack of a running machine are refused with the same messages, `pack run` under
`Start-Process -RedirectStandardOutput` printed `SP_PACK_OK`, and the pack cache held 2470.6 MB
after each run.

## On v1.38.2 the stub is named `.exe` for you

Every way of running an artifact worked again, and the stub's name changed:

```
pack create --image alpine --output wpack      7.4 s, wpack.exe 51806081 bytes, wpack.exe.smolmachine 20713798
pack run --sidecar wpack.exe.smolmachine -- sh -c "echo PACK_RUN_OK"   PACK_RUN_OK, 4.1 s
wpack run -- sh -c "echo STUB_NOEXT_OK"   (from cmd, which finds wpack.exe)   STUB_NOEXT_OK
named.exe run -- sh -c "echo STUB_RUN_OK; uname -sr"                    STUB_RUN_OK, Linux 6.18.60, 6.7 s
machine create --from wpack.exe.smolmachine, start, exec                FROM_PACK_OK, x86_64
pack create --from-vm (stopped source), then pvm.exe run -- cat /root/marker.txt   FROMVM_MARKER_1202
pack create --single-file --output single.exe, then single.exe run      SINGLE_OK, 72421538 bytes, no sidecar
```

- **`--output wpack` now writes `wpack.exe` and `wpack.exe.smolmachine`**, from v1.38.0 (#2485):
  the stub gets `.exe` appended unless the name already ends in it, and the sidecar follows the
  stub's full name. So a script that passes `--output <name>` and then looks for
  `<name>.smolmachine` finds nothing on Windows; look for `<name>.exe.smolmachine`, or name the
  output `<name>.exe` and expect `<name>.exe.smolmachine`, which works on every release.
- `p.exe -- sh -c ...` is still refused, now with `unexpected argument 'sh' found` and `tip:
  subcommand 'sh' exists; to use it, remove the '--' before it`; put the command after `run --`.
- `pack create --from-vm` of a running machine is still refused with `Stop it first with: smolvm
  machine stop --name <vm>`.
- `pack run` under `Start-Process -RedirectStandardOutput` printed its output (`SP_PACK_OK`), so
  the empty capture recorded on v1.14.6 below did not recur.
- The pack cache in `%LOCALAPPDATA%\smolvm-pack` held 2470 MB after one pass of these runs and
  4941 MB after two; a stub run created `%LOCALAPPDATA%\smolvm-libs`. The `teardown` packet removes
  both.

## On v1.34.0 artifacts run again

Both paths pack and every way of running the result works, through `pack run --sidecar`, through
the stub and through `machine create --from`:

```
pack create --image alpine --output wpack      20.3 s, wpack 44382172 bytes, wpack.smolmachine 20203310
pack run --sidecar wpack.smolmachine -- sh -c "echo PACK_RUN_OK"      PACK_RUN_OK, 3.6 s
p.exe run -- sh -c "echo STUB_RUN_OK; uname -sr"                      STUB_RUN_OK, Linux 6.18.60
machine create --from wpack.smolmachine, start, exec                  FROM_PACK_OK, x86_64
pack create --from-vm (stopped source), then pvm.exe run -- cat /root/marker.txt   FROMVM_MARKER_1109
pack create --single-file --output single.exe, then single.exe run    SINGLE_OK, 64479058 bytes, no sidecar
```

- **Name the output `<name>.exe`.** `--output named.exe` writes `named.exe` and
  `named.exe.smolmachine`, which run as they are. `--output wpack` still writes a stub with no
  extension, which `cmd` refuses as `not recognized as an internal or external command`.
- **A command goes after `run --`.** `p.exe -- sh -c ...` is refused with `unexpected argument
  'sh' found`, and `p.exe sh -c ...` is read as the `sh` alias of `shell`.
- `pack create --from-vm` of a running machine is refused with the remedy, `Stop it first with:
  smolvm machine stop --name <vm>`.
- A stub run created `%LOCALAPPDATA%\smolvm-libs`, and the pack cache in
  `%LOCALAPPDATA%\smolvm-pack` held 1218 MB after these runs. The `teardown` packet removes both.

## From v1.18.2 to v1.22.2 an artifact could not be run here

Run on 2026-10-03 on Windows 11 Home build 10.0.26200 UBR 9457. `pack create` still works on both paths: `--from-vm` of a machine
holding a marker wrote `pk` (45.6 MB) and `pk.smolmachine` (17.7 MB) in 6.8 s, and an image pack
wrote its pair too. **Running either fails**, through the renamed stub, through
`pack run --sidecar` and through `machine create --from`, at the first layer:

```
extract assets: extracting C:\Users\<user>\AppData\Local\smolvm-pack\298779be\layers\48b0d0cc....tar
into ...\layers\48b0d0cc... failed, nothing was kept: The filename, directory name, or volume
label syntax is incorrect. (os error 123)
```

The same `pack create --image alpine` and `pack run --sidecar` on the same host on 2026-10-03,
with the pack cache emptied before each release:

| release | run |
|---|---|
| v1.14.6, v1.16.1 | `PACK_RUN_OK` |
| v1.18.2, v1.19.3, v1.20.2, v1.21.1, v1.22.2 | `os error 123` |

`alpine:3.19`, `alpine:3.20` and `busybox` fail the same way on v1.22.2, so it is not one image.
v1.25.2 fixed it (#1617, the owner record for a directory entry), and v1.28.1 fixed the `os error
5` on read-only entries that followed (#1784). The sections below record what worked on v1.14.6.

## What was verified

The image path works.

```powershell
& $exe pack create --image alpine --output "$dir\wpack"
& $exe pack run --sidecar "$dir\wpack.smolmachine" -- sh -c "echo PACK_RAN_OK"
& $exe pack run --sidecar "$dir\wpack.smolmachine" --info
```

Observed:

```
pack create  in 12.9s
Creating storage template...
Packed: ...\wpack (stub: 31615KB, total: 49851KB)
Assets: ...\wpack.smolmachine (18234KB compressed)

pack run     exitcode 0   PACK_RAN_OK
pack run --info            Platform: linux/amd64   Memory: 8192 MiB   Checksum: 1f7ced2a
```

## `--from-vm` works here, and the marker proves it

**The 2026-09-11 run on v1.14.6 was the first `pack create --from-vm` on Windows.** A marker was
written inside the source machine, the machine was packed, and the marker was read back out of the
artifact:

```
----- B. pack create --from-vm (never run on Windows before)
  Created machine: psrc
    out: Machine 'psrc' running (PID: 12908)
    FROMVM_MARKER_0911
    Stopped machine: psrc
  Assets: C:\...\pvm.smolmachine (18239KB compressed)
  artifacts: pvm, pvm.smolmachine
----- read the marker back out of the artifact
  FROMVM_MARKER_0911
```

Reading the marker back out is the assertion, not the boot. The export helper VM, fixed at 8192 MiB
on v1.14.6, behaves as `references/traps.md` describes; nothing on this host hit that ceiling.

## Through v1.37.7 the stub was written without `.exe`

`pack create -o <name>` wrote the stub with no extension, and PowerShell will not execute it:

```
  pimg   44354243
  pimg.smolmachine   18678054
```

```
ERROR: Cannot run a document in the middle of a pipeline: C:\...\pimg.
```

Rename the stub to `p.exe`, keeping `p.exe.smolmachine` beside it, and the same artifact runs:

```
PACK_IMG_OK
```

The sidecar has to be renamed with it: the stub looks for `<stub name>.smolmachine`. Still present
on v1.34.0, where naming the output `<name>.exe` avoids it; from v1.38.0 smolvm appends `.exe`
itself.

## An artifact built for another architecture is refused by Windows, not by smolvm

An arm64 stub built on macOS with the v1.14.6 darwin release, carried to this x86_64 Windows host:

```
Program 'parm.exe' failed to run: The specified executable is not a valid application for this OS platform.
```

The stub is a macOS arm64 binary, so Windows refuses to load it before any smolvm code runs. **This
is a platform answer rather than a pack-format one**, and it is the cross-architecture answer for
this pair: the stub runs only on the platform it was built on.

## The template requirement the caveats describe is already satisfied

`AGENTS.md` says `pack create` on Windows "needs `storage-template.ext4` /
`overlay-template.ext4` beside `smolvm.exe` (Windows has no host `mkfs.ext4`)". **The release
ships both**, uncompressed at 536870912 bytes each, in the same folder as the exe, so the
requirement is met out of the box and needs no user action.

This is a real platform difference rather than a mistake in the caveat: the Unix releases ship
those templates as `.zst`, and Windows ships them expanded.

## The trap that makes `pack run` look broken

`pack run` returned **no output at all** under `Start-Process -RedirectStandardOutput`, which
reads as a silent failure. The same command through `cmd /c "... > out.txt 2>&1"` exits 0 and
prints `PACK_RAN_OK`.

**Do not conclude `pack run` is broken on Windows from an empty capture.** Check the invocation
first. This is the same captured-output shape that affects `machine start` there, which the
`install` packet's Windows page describes in full.

## What was never run here

- **An x86_64 Windows artifact carried to another host.** The pair that was tried is the reverse,
  above, and it is refused by the OS loader.
- **`pack push`, `pack pull` and `pack inspect`** against a registry.
