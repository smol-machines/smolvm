# Docker in a machine on Windows: it cannot work

**Not a Windows use case, and this is where the page stops.** The cause is in the bundled guest
kernel, not in the procedure, so there is no configuration a user can reach for.

## On v1.39.0, v1.38.3 and v1.38.2: `dockerd` starts, and no container does

**Re-run on 2026-12-04 against v1.39.0**, twice, with the same results as on v1.38.3: `bridge=0`,
`No such device` for `mqueue` and no `mqueue` line in `/proc/filesystems`; `dockerd` 29.10.1 up
after 3.5 s on `overlayfs` in both runs with `/var/lib/docker` on `/dev/vda`, `docker pull` worked,
and both `docker run` lines failed at `error mounting "mqueue" to rootfs at "/dev/mqueue"`; after a
stop and a start `dockerd` answered after 0.4 and 0.5 s with `alpine:latest` still listed. v1.39.0
pins libkrunfw `db051861`, the commit before #63.

**Re-run on 2026-12-04 against v1.38.3**, twice, with the same results as the v1.38.2 run below:
the probe gave `bridge=0` and `No such device` for `mqueue`, `/proc/filesystems` had no `mqueue`
line, and the packet's Smolfile brought `dockerd` 29.10.1 up after 3.7 and 3.4 s on `overlayfs`
with `/var/lib/docker` on `/dev/vda`, `docker pull` worked, and both `docker run` lines failed at
`error mounting "mqueue" to rootfs at "/dev/mqueue"`. After `machine stop` and `machine start`,
`dockerd` answered again after 0.5 s with `alpine:latest` still listed.

Run on 2026-12-02 on Windows 11 Home build 10.0.26300 UBR 9974, guest kernel 6.18.60. The kernel
probe below gave `bridge=0` twice, so bridge networking is now in the guest kernel, and
`mount -t mqueue` still failed with `No such device`; `/proc/filesystems` has no `mqueue` line.
The packet's own `assets/docker.smolfile` then ran once, by hand:

```
dockerd_up=True after_s=3.4 info=29.10.1 overlayfs
/dev/vda  ...  /var/lib/docker
docker pull -q alpine                        docker.io/library/alpine:latest
docker network ls                            bridge, host, none
docker run --rm alpine echo NESTED_OK        error mounting "mqueue" to rootfs at "/dev/mqueue" ... no such device
docker run --rm --network=host alpine ...    the same
```

So the daemon comes up with its default bridge network and its data on the machine's disk, and
every container fails at `/dev/mqueue`. **One kernel option is missing now, not two**:
`CONFIG_POSIX_MQUEUE`. The answer to "can I do this on Windows" is still no. The record below is
the v1.14.2 run, from when both options were off.

Established on Windows 11 Home build 26200 x86_64 against smolvm v1.14.2. **A re-run was attempted
on 2026-09-11 against v1.14.6** on Windows 11 Home build 10.0.26200.0 UBR 9445 and **never reached
the question**: both attempts died pulling the image.

```
Error: agent operation failed: pull image: crane blob failed for layer sha256:23be5e15...:
  copying blob docker.io/library/docker@sha256:23be5e15...: unexpected EOF

Error: io operation failed: A connection attempt failed because the connected party did not
  properly respond after a period of time, or established connection failed because connected
  host has failed to respond. (os error 10060)
```

Neither is a kernel result. This is the same large-image pull failure the `gpu-cuda` packet's
Windows page records for `nvidia/cuda`, and it stops before any kernel feature is exercised, so
**nothing below was confirmed or refuted on v1.14.6.** Everything on this page remains the v1.14.2
record.

## How far it gets

```
create (Smolfile + --net-backend virtio-net)   in 0.6s   Init commands: 5
start  (init runs apk add docker)              in 10.7s
docker --version                               Docker version 25.0.5
df /var/lib/docker                             /dev/vda ... /storage
```

So the storage requirement this use case is built around is satisfied: the bind mounts land on the
ext4 disk exactly as on Linux and macOS.

## Where it stops

With the default configuration `dockerd` will not start at all:

```
failed to start daemon: Error initializing network controller:
error creating default "bridge" network: operation not supported
```

The guest kernel has no bridge support, confirmed directly:

```
ip link add name testbr0 type bridge
ip: RTNETLINK answers: Not supported
```

`dockerd --bridge=none` **does** start and reports a healthy daemon:

```
Server Version: 25.0.5
Storage Driver: overlay2
Docker Root Dir: /var/lib/docker
```

but creating any container then fails on a second missing kernel feature:

```
docker run --rm --network=host alpine echo hi
docker: Error response from daemon: failed to create task for container:
  ... error mounting "mqueue" to rootfs at "/dev/mqueue":
  mount mqueue:/dev/mqueue ... : no such device: unknown.
```

**Two kernel options are missing from the Windows libkrunfw build**: bridge networking and POSIX
message queues. Confirmed against the config itself: `config-libkrunfw-windows_x86_64` carries
`# CONFIG_POSIX_MQUEUE is not set` and `# CONFIG_BRIDGE is not set`, while the Linux
`config-libkrunfw_x86_64` has both set to `y`.

The upstream example's own "Kernel requirements" comment lists `CONFIG_BRIDGE` and the netfilter
options as required; `CONFIG_POSIX_MQUEUE` is not in that list and is also needed.

**A healthy daemon is not the finish line.** `--bridge=none` gets `dockerd` up, which is exactly
the shape of a workaround that looks like it worked, and containers still cannot be created.

## Answering this without pulling a dind image

The two missing options can be probed directly from a plain `alpine` guest, which is small enough
to pull on a network that cannot carry the `docker` image. Report each by exit code rather than by
reading the message:

```
ip link add name testbr0 type bridge   ; echo bridge=$?
mount -t mqueue none /dev/mqueue       ; echo mqueue=$?
```

Two non-zero exits mean the kernel is still missing both and this page stands. Two zeroes mean the
guest kernel has changed and everything above needs re-running. This is the check to run first on
any new build: it costs one small pull and answers in seconds.

**Run on v1.22.2 on 2026-10-03** on Windows 11 Home build 10.0.26200 UBR 9457, guest kernel 6.12.95: the bridge gave
`RTNETLINK answers: Not supported` and the mount `mounting mqueue on /dev/mqueue failed: No such
device`, so both options were off then. On v1.38.2 the bridge gave `0` and the mount still failed,
which is the case the section at the top of this page covers.

## What would change this

A smolvm release whose libkrunfw has `CONFIG_POSIX_MQUEUE` on for Windows: libkrunfw #63 made
that change on 2026-12-04, after v1.38.3, and v1.39.0 still pins the commit before it. `CONFIG_BRIDGE` is already on by v1.38.2. Nothing in
smolvm's own code. Until then, use the `dev-env` or `local-api` packets on Windows and run containers
somewhere else.

`guides/docker-in-a-machine.md` carries no platform note and reads as applying to every host
smolvm supports.
