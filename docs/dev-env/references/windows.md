# A dev machine on Windows

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64 (Intel Core Ultra 9 185H, 31.6 GB), in an elevated session, twice, with the packet's own
`assets/dev.smolfile`: the first start in 5.3 and 3.8 s, each stop in 0.4 to 0.6 s and each start
in 0.6 to 1.0 s, and every check after each start read as on v1.38.3 below. What changed is the
idle core further down.

**Re-run on 2026-12-04 against v1.38.3** on the same host, twice: the first start in 4.7 and 4.4 s, `init_ran_as=root`, `exec_user=app`,
`workdir=/app`, requests 2.34.2, then three stops and starts, each stop in 0.5 to 0.7 s and each
start in 0.6 to 1.3 s with `Init already completed, skipping 3 command(s)`, and after every start
the marker, requests 2.34.2, the `$HOME` and `/storage` files read back, `/tmp` read `WIPED`, and
`init` counted once. **A dev machine on Windows survives a stop and a start**, so the use case
holds there as it does on Unix, as it did on v1.38.2 (2026-12-02, the first start in 3.8 s),
v1.34.0 and v1.22.2. The transcripts below are from
the **2026-09-11 run against v1.14.6** on build 10.0.26200 UBR 9445.

The timings in the next section are from the earlier run on the same host, on v1.14.2, and were
not measured again.

## What works, and matches Unix exactly

```
create                  in 0.5s   Created machine: wd   Init commands: 2
first start             in 4.9s   Running 2 init command(s)...
init user / exec user   initran=root   execuser=app   workdir=/tmp
install requests        in 9.1s   2.34.2
stop                    in 0.4s   Stopped machine: wd
```

So `init` runs as root while the workload runs as the Smolfile `user`, identical to Linux and
macOS, and `init` runs once: the second start printed
`Init already completed, skipping 2 command(s)`.

## Stop and start, which is what this use case rests on

Run on v1.14.6 through create, start, stop, start, stop, start, with a marker written inside the
machine and read back after each start:

```
Created machine: wd
  --- first start
    out: Machine 'wd' running (PID: 2028)
    MARKER_V1146
  --- stop 1
    Stopped machine: wd
  --- start 2 (this is what failed on v1.14.2 with Bad message os error 74)
    out: Machine 'wd' running (PID: 14784)
  --- marker after start 2
    MARKER_V1146
  --- stop 2
    Stopped machine: wd
  --- start 3
    out: Machine 'wd' running (PID: 13820)
  --- marker after start 3
    MARKER_V1146
```

**Both restarts succeed and the marker survives both.** State written inside the machine is still
there after a stop, which is the promise this packet makes everywhere else.

On v1.14.2 the second start failed with `pull image: Bad message (os error 74)` and left the
machine stopped, which is
[smolvm#1196](https://github.com/smol-machines/smolvm/issues/1196) and is fixed in v1.14.6.

## The device ceiling, through v1.22.2

Through v1.22.2 WHP gave the guest an eleven-IRQ budget, the same as Linux x86_64: **four `-v`
mounts booted and five failed** with `no more IRQs are available`, and **publishing ports added one
network device, however many ports**, so four mounts plus two ports failed while two plus two
booted. A dev machine with a source tree, a cache, a build output and a config mounted was at the
limit before it published a port.

v1.23.0 ships a libkrun whose x86_64 guests have IRQs 5 to 23 (#1521). On v1.39.0, as on
v1.38.3 and v1.38.2, ten mounts, and eight mounts with two published ports, boot on the tested host, so on a
current release the limit
no longer shapes a dev machine. Before v1.23.0, keep to four mounts.

## An idle dev machine no longer keeps a core busy

The Smolfile sets `net = true`. On v1.39.0 the machine's own `_boot-vm` process used 0.005 and
0.012 of a host core over ten seconds while its workload slept, one per run. Through v1.38.3 a
machine with networking on used about one core: 1.02 and 0.91 on v1.38.3, 0.94 to 0.95 on
v1.38.2, where a machine without `--net` idled at 0.02
([smolvm#2467](https://github.com/smol-machines/smolvm/issues/2467), open on 2026-12-04). On
v1.38.3 or earlier, stop a dev machine that is not in use.

## Driving it from a script

`machine start` never returns to a caller that captures its output through a file redirect
(`cmd /c ... > out.txt`): the background VM inherits the handle. Use `Start-Process
-RedirectStandardOutput` and poll `HasExited`. The full measurement and the working pattern are in
the `install` packet's `references/windows.md`.

A dev machine's disks land in `%LOCALAPPDATA%\smolvm`, or under the `SMOLVM_DATA_DIR` root as
from v1.38.2 to v1.39.0, and have to be removed by hand. See the `teardown` packet.
