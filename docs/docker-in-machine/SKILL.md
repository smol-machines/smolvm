---
name: docker-in-machine
description: Runs a Docker daemon inside a smolvm machine and shows it working there, which is what tools that call Docker themselves need, such as a test suite that starts containers, an image build, or a coding agent that launches containers. Use when dockerd will not start inside a machine; when Docker worked on the first boot and broke after a stop and start; when deciding where Docker's data directory has to live; or when checking whether this is possible on a given platform at all. Do not use it to run OCI images, which smolvm boots natively without Docker, and do not attempt it on Windows, where the bundled guest kernel cannot support it.
---

# A Docker daemon inside a machine

Verified on **smolvm v1.39.0** on macOS arm64 and on Linux aarch64, 2026-12-04, and on **v1.39.4** on Linux x86_64, 2026-12-05. Done means `docker info` succeeds inside the guest, a nested container runs, and
Docker's data sits on the ext4 storage disk rather than the rootfs overlay.

**On Windows no container runs in a machine.** Up to and including v1.22.2 the guest kernel had
neither bridge networking nor POSIX message queues, so `dockerd` could not create its default
network. From v1.38.2 to v1.39.0 the bridge is there and `dockerd` starts, and every container
still fails mounting `/dev/mqueue`; libkrunfw #63 adds the missing option, and no release carries
it yet (v1.39.0 pins the commit before it).
`references/windows.md` has the evidence and the direct kernel probe.

## Docker's data has to be on the machine's disk on every start

From v1.28.1 a disk volume, a guest path with no host side, is a directory on the machine's ext4
disk, bound into the workload on every start ([#1787](https://github.com/smol-machines/smolvm/pull/1787)).
`assets/docker.smolfile` declares `/var/lib/docker` and `/var/lib/containerd` that way, and its
`docker:dind` image starts `dockerd` itself on every start, so nothing has to be re-applied after a
stop and start.

**On v1.28.0 and earlier, `init` runs once, so the bind mounts are gone on the second boot** and
have to be re-applied on every start. `assets/docker-bind-mounts.smolfile` is that configuration,
and `scripts/start-dockerd.sh` re-applies the mounts and starts the daemon, as the upstream
example's "Start dockerd" recipe does. Reproduced on both hosts on v1.14.2, v1.18.2 and v1.22.2,
on macOS on v1.16.1, and with that file on v1.29.0:

```
Init already completed, skipping 5 command(s)
NO_BIND_MOUNTS_AFTER_RESTART
DOCKERD_DOWN
```

Running `scripts/start-dockerd.sh` afterwards restored everything, and `docker images` still
listed `alpine:latest`, because the images are on `/storage`. **The failure mode is a daemon that
will not start, or one running on the wrong filesystem, not lost data.**

`init` runs on the first start only, as [`smolfile.md`](../smolfile.md) says, whatever
`machine create --help` said before v1.23.7. More in `references/traps.md`.

## Procedure

**1. Preflight.**

```bash
scripts/preflight.sh
```

`docker_in_machine=verified` on macOS and Linux, `unavailable` on Windows with the reason.

**2. Create.** `assets/docker.smolfile`, for v1.28.1 and later, is `docker:dind` with the two disk
volumes. On v1.28.0 and earlier pass `assets/docker-bind-mounts.smolfile`, the upstream example's
configuration, shipped here because **the release tarball does not contain `examples/`**.

```bash
scripts/create-docker-machine.sh              # name defaults to smolskill-docker
scripts/create-docker-machine.sh smolskill-docker assets/docker-bind-mounts.smolfile   # v1.28.0 and earlier
```

With the bind-mount file the `apk add docker` happens on the **first start** and dominates the
time.

**3. Wait for the daemon. Run this on every start, not only the first.**

```bash
scripts/start-dockerd.sh
```

With the disk volumes it waits for the image's own `dockerd` to answer `docker info`. With the
bind-mount file, where nothing starts the daemon, it re-applies both bind mounts, clears a stale
pid file and starts `dockerd` with the `overlay2` driver, printing `starting dockerd on the bind
mounts`. On v1.29.0 with the volumes:

```
 Server Version: 29.9.0
 Storage Driver: overlayfs
 Docker Root Dir: /var/lib/docker
server_version=29.9.0
result=dockerd_up
```

**4. Prove it, on the right filesystem.**

```bash
scripts/verify-docker.sh
```

```
storage_driver=ok (overlayfs)
docker_root_device=ok (/dev/vda)
pull=docker.io/library/alpine:latest
nested_container=ok (NESTED_OK)
host_network=ok (HOSTNET_OK)
host_socket=present (.../vms/<hash>/docker.sock)
result=docker_ok
```

`overlayfs` is the name Docker 29's containerd image store reports; Docker 25 on the bind-mount
file reports `overlay2`, and the check takes either.

`docker_root_device` is the check that matters. `docker info` succeeds while `/var/lib/docker`
sits on the rootfs overlay, and the failure that follows is confusing and much later.

**5. Use it, and clean up only when it is no longer wanted.** A machine someone asked for is the
deliverable: leave it running and give them its name. Their own code gets in with
`smolvm machine cp <file> smolskill-docker:/workspace/<file>` or a `-v` mount on create, and runs
with `smolvm machine exec --name smolskill-docker -- ...`; with no `docker` client on the host, code
that calls Docker runs inside the machine against this daemon. What this packet shows is the
daemon: `docker info`, a nested container and host networking.

```bash
scripts/cleanup.sh --purge
```

`cleanup.sh` waits up to 20 seconds, polling the machine list, and prints `waiting=up to 20s`
first: an ephemeral machine's entry retires after its run returns.

## Why Docker's data has to live on the machine's disk

A hard requirement, not a preference. The smolvm rootfs overlay uses the initramfs (ramfs) as its
lower layer, ramfs has no file-handle support, and overlayfs then rejects it as an upper dir for
Docker's nested overlay. Both mounts are needed: `/var/lib/containerd` holds the snapshotter's
overlay state and fails the same way.

That is why both Smolfiles declare `storage = 20` and put the two directories on it, as disk
volumes or as bind mounts from `/storage`, and why every check here is against `/dev/vda`.

## The host-side socket

`docker_socket = true` bridges the guest's `/var/run/docker.sock` to a host path under the
machine's data directory:

```bash
D=$(smolvm machine data-dir --name smolskill-docker)
DOCKER_HOST=unix://$D/docker.sock docker ps      # needs a docker client on the host
```

The socket is created and `verify-docker.sh` asserts it exists. **Driving it from the host was not
verified**: neither host used here has a `docker` client.

## Security defaults, and why they are the defaults

- **`docker_socket = true` is the one line here that gives something outside the VM real
  authority.** A process on the host that can open that socket can start containers inside the
  machine, mount paths the machine can see and read anything they hold. Leave it off unless a host
  tool actually needs it, which is why nothing in this packet's own checks depends on it.
- **A Docker daemon inside the machine is root inside the machine, and that is the point.** The VM
  boundary is what makes it acceptable: treat root in the guest as untrusted, as the
  [security model](../security-model.md) says, and every forwarded mount, port and network
  permission becomes part of what the nested containers can reach.
- **`--network=host` inside the guest is the guest's network, not yours.** It is verified here
  because Testcontainers and Compose commonly need it, and it is contained by the VM rather than
  by Docker.
- **`net = true` is outbound access for the whole machine**, and it is required for this use case
  because `apk add docker` and every `docker pull` need it. Scope it with `--allow-host` where the
  set of registries is known.
- **The scripts wrap the public CLI only.** They edit no smolvm configuration and nothing under
  `~/.smolvm`, and cleanup deletes only names it recorded under the `smolskill-` prefix.

## Platform arms

- **macOS arm64**: v1.39.0, v1.38.3, v1.38.2, v1.34.0 and v1.29.0 with the disk volumes, every check passed before and after a stop and
  start; the bind-mount file on v1.29.0 too, the restart trap and its recovery included.
- **Linux aarch64**: v1.18.2 and once on v1.22.2, with the Smolfile's memory at 1024 MiB: the Lima
  host could not boot larger guests inside the fixed 30 s readiness window, and the `install`
  packet's traps have the numbers. On a small or busy host, lower `memory` before suspecting
  Docker; 1024 MiB was enough for `dockerd` and a nested alpine container. On v1.38.2 the Smolfile
  as shipped passed every check, before and after a stop and start.
- **Linux x86_64**: verified on v1.39.4 and v1.34.0, twice each, on an NVIDIA A10 cloud host, with the Smolfile as
  shipped.
- **Windows x86_64**: **does not run on v1.39.0**, re-run twice on 2026-12-04 with the same
  results as on v1.38.3 the same day and v1.38.2. On 2026-12-02 (Windows 11 Home build 10.0.26300 UBR 9974) the packet's
  Smolfile brought `dockerd` up with its bridge network, and `docker run` failed on `error
  mounting "mqueue"`; the kernel probe gave `bridge=0` and `No such device` for `mqueue`. On v1.22.2 both were missing. `references/windows.md` has both runs.

## Eval prompts, and what they produced

**1. "Give me a machine with a Docker daemon inside it, and show me Docker actually works in
it."**

On v1.18.2, both hosts identical:

```
docker_version=Docker version 25.0.5, build d260a54c81efcc3f00fe67dee78c94b16c2f8692
result=installed
server_version=25.0.5
result=dockerd_up
storage_driver=ok (overlay2)
docker_root_device=ok (/dev/vda)
nested_container=ok (NESTED_OK)
host_network=ok (HOSTNET_OK)
result=docker_ok
```

On v1.38.2, 2026-12-03, macOS arm64, with `assets/docker.smolfile`: `docker_version=Docker version
29.10.1, build c48360f`, `result=installed`, `result=dockerd_up`, `storage_driver=ok (overlayfs)`,
`docker_root_device=ok (/dev/vda)`, `nested_container=ok (NESTED_OK)`, `host_network=ok
(HOSTNET_OK)` and `result=docker_ok`.

On v1.38.3, 2026-12-04, twice: the same eight lines.

**2. "Docker worked yesterday and today `dockerd` will not start. Nothing changed."**

Reproduced on both hosts by stopping and starting the machine, with the lines shown under the
trap above; `scripts/start-dockerd.sh` then brought it back to `result=docker_ok` with
`alpine:latest` still listed.

On v1.38.2, 2026-12-03, macOS arm64, twice from fresh `HOME`s, it did not reproduce with
`assets/docker.smolfile`: after the stop and start the workload had `dockerd` up, `start-dockerd.sh`
only waited for it (the second run's `docker info` answered before it ran), and `verify-docker.sh`
gave `result=docker_ok` with `alpine:latest` listed. With `assets/docker-bind-mounts.smolfile`, run
once, it did: `Init already completed, skipping 5 command(s)`, then `NO_BIND_MOUNTS_AFTER_RESTART`
and `DOCKERD_DOWN` from a `mountpoint` and `docker info` check, and `start-dockerd.sh` printed
`starting dockerd on the bind mounts` and brought it back to `result=docker_ok` with `alpine:latest`
listed. So the first question is which Smolfile the machine was created from.

On v1.38.3, 2026-12-04, twice from fresh `HOME`s, both Smolfiles did as on v1.38.2: no repro with
`assets/docker.smolfile`, and with `assets/docker-bind-mounts.smolfile` the same
`NO_BIND_MOUNTS_AFTER_RESTART` and `DOCKERD_DOWN`, brought back by `start-dockerd.sh` to
`result=docker_ok` with `alpine:latest` listed.

**3. "Can I do this on Windows?"**

**No**, and the answer is short enough to give without running anything: the bundled guest kernel
has no `CONFIG_POSIX_MQUEUE`, so every container fails on `/dev/mqueue`. On v1.38.2 the daemon
comes up with its bridge network and then no container starts; through v1.22.2 `CONFIG_BRIDGE` was
off too, and `dockerd` failed on `error creating default "bridge" network: operation not
supported`. `references/windows.md` has both runs. Re-run on Windows on 2026-12-04 against
v1.38.3 and v1.39.0, twice each, with the same results, so the answer stays no until a smolvm
release carries libkrunfw #63.

## Re-verified on v1.39.4, Linux x86_64

Run 2026-12-05 PT against v1.39.4 from the published release, checksum checked, on an
**NVIDIA A10** cloud instance (Ubuntu 22.04.5 x86_64, 30 cores, 222 GiB), twice, each pass from a
fresh isolated `HOME`, with this version's scripts.
Both passes: Docker 29.10.1 on `overlayfs` with its data on `/dev/vda`, `NESTED_OK`, `HOSTNET_OK`
and `result=docker_ok`, the same after a restart. Eval prompts 1 and 2, twice: the shipped
Smolfile gave `docker_ok` after a restart with `alpine:latest` still listed; the bind-mount
Smolfile (Docker 29.9.3) said `NO_BIND_MOUNTS_AFTER_RESTART` and `DOCKERD_DOWN`, and
`start-dockerd` brought it back to `docker_ok`. Prompt 3 needs a Windows host and was not run.

## Re-verified on v1.39.0, macOS arm64

Run 2026-12-04 PT against v1.39.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`;
macOS only. Every step with the disk volumes: Docker
29.10.1, `docker_root_device=ok (/dev/vda)`, `nested_container=ok (NESTED_OK)` and
`result=docker_ok`, again after a stop and start. Eval prompts 1 and 2, twice: the same eight lines;
no repro with `assets/docker.smolfile`, and with `assets/docker-bind-mounts.smolfile`
`NO_BIND_MOUNTS_AFTER_RESTART` and `DOCKERD_DOWN`, brought back by `start-dockerd.sh` to
`result=docker_ok` with `alpine:latest` listed. Prompt 3 needs a Windows host and was not run.

## Re-verified on v1.39.0, Linux aarch64

Run 2026-12-04 PT against v1.39.0 from the published release, checksum checked, on Lima
`linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB, nested on a 16 GiB M4 Mac), twice, each pass from a
fresh isolated `HOME`; Linux only. Every step with the disk volumes, both passes: Docker 29.10.1, `storage_driver=ok (overlayfs)`,
`docker_root_device=ok (/dev/vda)` and `result=docker_ok`, before and after a stop and start.
Eval prompts 1 and 2 with `assets/docker.smolfile`, twice: `result=docker_ok` before and after the
restart. With `assets/docker-bind-mounts.smolfile` the second pass gave `NO_BIND_MOUNTS_AFTER_RESTART`,
`DOCKERD_DOWN` and `result=docker_ok` after `start-dockerd.sh`; in the first, dockerd stopped with
`timeout waiting for containerd to start` on both starts.

## Re-verified on v1.38.3

Run 2026-12-04 PT against v1.38.3 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`.
On Linux this release ran once, before v1.39.0 replaced it; the Linux stamp is in the section above. Every step with the disk volumes:
Docker 29.10.1, `docker_root_device=ok (/dev/vda)`, `nested_container=ok (NESTED_OK)` and
`result=docker_ok`, again after a stop and start.

## Re-verified on v1.38.2

Run 2026-12-02 PT against v1.38.2 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`,
and once on Lima `linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB). Every step on both hosts with the disk
volumes: Docker 29.10.1, `docker_root_device=ok (/dev/vda)`, `nested_container=ok (NESTED_OK)` and
`result=docker_ok`, again after a stop and start.

## Re-verified on v1.34.0

Run 2026-11-09 PT against v1.34.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4), twice, the second time from a fresh `HOME`, and once
on Lima `linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB). Every step on both hosts with the disk volumes:
Docker 29.9.3, `docker_root_device=ok (/dev/vda)`, `nested_container=ok` and `result=docker_ok`,
again after a stop and start.

On Linux x86_64 (Ubuntu 22.04, KVM, an NVIDIA A10 cloud host with 30 cores and 222 GiB), twice on
2026-11-09, each pass from a fresh `HOME`, every step with the disk volumes: Docker 29.9.3,
`docker_root_device=ok (/dev/vda)`, `nested_container=ok (NESTED_OK)` and `result=docker_ok`, again
after a stop and start.

## Re-verified on v1.29.0, with the disk volumes

Run 2026-10-15 PT against v1.29.0 from the published release (the `darwin-arm64` archive, checksum
checked), under a fresh isolated `HOME` on macOS 27.0.1 arm64, twice, the second time from a fresh
`HOME`. Linux was not run.

`create-docker-machine.sh` gave `result=installed` (Docker 29.9.0) in 17 s, `start-dockerd.sh`
`result=dockerd_up` without starting a daemon of its own, and `verify-docker.sh`
`storage_driver=ok (overlayfs)`, `docker_root_device=ok (/dev/vda)`, `nested_container=ok
(NESTED_OK)`, `host_network=ok (HOSTNET_OK)`, `host_socket=present` and `result=docker_ok`. After a
stop and start `df` put both directories on `/dev/vda`, `alpine:latest` was still listed, and the
same checks passed. The first run's `verify-docker.sh` expected `overlay2` and failed on that line
alone; the check now takes either name. With `assets/docker-bind-mounts.smolfile`,
`start-dockerd.sh` printed `starting dockerd on the bind mounts` after each start and
`verify-docker.sh` gave `result=docker_ok`.

## Re-verified on v1.29.0, with the bind mounts

Run 2026-10-15 PT against v1.29.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.0.1 arm64, the scripts twice, the second time from a fresh `HOME`, and
the checks beyond them once. Linux was not run, so the Linux stamp stays on its earlier release.

`create-docker-machine.sh` gave `result=installed` (Docker 25.0.5), `start-dockerd.sh`
`result=dockerd_up`, and `verify-docker.sh` `docker_root_device=ok (/dev/vda)`,
`nested_container=ok (NESTED_OK)` and `result=docker_ok`. After a stop and start the machine
printed `Init already completed, skipping 5 command(s)`, `NO_BIND_MOUNTS_AFTER_RESTART` and
`DOCKERD_DOWN`; `start-dockerd.sh` brought it back and `alpine:latest` was still listed.

## Re-verified on v1.22.2

Run 2026-10-03 PT against v1.22.2 from the published release, checksum checked, under an isolated
`HOME` on macOS 27.0.1 arm64, twice, the second time from a fresh `HOME`. On Lima `linux-kvm`
(Ubuntu 24.04 aarch64) guests above 2048 MiB timed out on 2026-10-03, so the Linux lines below are
a single run and the Linux stamp stays on its earlier release.

macOS: `result=docker_ok` with `docker_root_device=ok (/dev/vda)`, then after a stop and start
`Init already completed, skipping 5 command(s)`, `NO_BIND_MOUNTS_AFTER_RESTART`, `DOCKERD_DOWN`,
and `start-dockerd.sh` brought it back with `alpine:latest` still listed.

Linux aarch64 at `memory = 1024`: the same lines.

## What was not run

- **A container on Windows with `CONFIG_POSIX_MQUEUE` on.** The v1.39.0 and v1.38.3 daemons ran
  twice each and the v1.38.2 one once; libkrunfw #63 is in no smolvm release yet.
- **Driving the host-side `docker.sock` from a host `docker` client.** The socket is created and
  asserted; neither host here has a docker client to drive it with.
- **Compose and Testcontainers themselves.** The packet verifies `docker info`, a nested container
  and host networking, which is what those depend on, not the tools.

## Related packets

- `dev-env` for the `init`-runs-once semantics this is built on.
- `install` for the boot this assumes, `teardown` for the cleanup script.
