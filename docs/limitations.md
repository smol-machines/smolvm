# Known Limitations

* Network is opt-in (`--net` on `machine create`). The default backend carries TCP and UDP without emulating a network card, so the guest shows no `eth0` and `ping` fails with `Network unreachable` even while HTTP works. Check connectivity with `wget` or `curl`, not `ping`. Pass `--net-backend virtio-net` for a real interface, an address of its own, and ICMP.
* Volume mounts: directories only (no single files). Mounting at `/workspace` (`-v /host/dir:/workspace`) takes priority over the default storage-disk workspace, so your host directory is used instead.
* macOS: binary must be signed with Hypervisor.framework entitlements (`com.apple.security.hypervisor`). The shipped release is; a re-signed or freshly built binary silently loses it and every VM start then fails with `krun_start_enter returned: -22 (EINVAL)`. Re-sign it (ad-hoc is fine): `codesign --force --sign - --entitlements hv.entitlements <smolvm-bin>` where `hv.entitlements` is a plist containing `<key>com.apple.security.hypervisor</key><true/>`.
* GPU acceleration: what each host needs is in [GPU Acceleration, host requirements](gpu.md#host-requirements).
* Windows: `--net` works the same as on other platforms (virtio-net with inbound port-forwarding; TSI for outbound-only VMs), as do `machine exec` / interactive sessions. Checkpoints and pause/resume are supported. A branch must use `--freeze-source` because continuing its source is not implemented. Checkpoint capture rejects active virtiofs DAX mappings. Vulkan `--gpu` and NVIDIA `--cuda` are unavailable. Pack *create* needs `storage-template.ext4` / `overlay-template.ext4` next to `smolvm.exe` (Windows has no host `mkfs.ext4`). A pack whose image holds a file name Windows cannot store as written (a `:` as in Debian's `/var/lib/dpkg/info/<package>:amd64.list`, another reserved character or device name, or two names that differ only in case) has its layers unpacked inside each new machine instead of once on the host, so the first start of each machine from it takes longer.
* Published ports listen on the host's loopback. To reach one from another computer, name the host address in the mapping: `-p 192.168.1.10:8080:80`, or `0.0.0.0:8080:80` for every interface (in a Smolfile, `ports = ["192.168.1.10:8080:80"]`). `SMOLVM_PUBLISH_ADDR` is for fleet nodes, not for this: it moves every published port, and it also puts the host in fleet mode, where machines cannot reach private addresses (the LAN, the host's own addresses) and `allow_private` does not re-open them.

## Host mounts

Host directory mounts propagate host-side changes into guest inotify, so tools
such as Vite, nodemon, and file-watch test runners reload without polling. A
machine starts without waiting for the host to record the mounted tree; until
it has, host changes reach the guest's watchers late rather than at once. For
four million files that is about 8 seconds on macOS; packed machines on macOS
take longer, since the host looks over the tree a second time. Set `SMOL_NO_HOT_RELOAD=1` in the
host process to disable recursive watching, and that walk, for a machine with an
unusually large directory tree.

On x86_64 hosts, `SMOLVM_MOUNT_DAX=1` enables a 2 GiB virtiofs DAX window for
each user mount when the machine starts, which helps sequential or mmap-heavy
reads. This is a host process setting (set it on `smolvm serve` for served
machines), and an existing machine needs a stop/start to apply it. DAX does not
materially accelerate metadata-heavy traversal. Confirm it in the guest with
`grep virtiofs /proc/mounts`; an active mount includes `dax=always`.

On arm64 hosts, including every Apple silicon Mac, virtiofs DAX is off and
`SMOLVM_MOUNT_DAX` has no effect: Linux's filesystem DAX is not correct on
architectures with virtually indexed caches, so the bundled arm64 guest kernel is
built without FUSE DAX, and the engine reserves no DAX window there
(`src/agent/virtiofs.rs`). Host mounts on these hosts always go through the
buffered virtiofs path.

* Each guest TCP connection or UDP flow holds one socket in the machine's host
  process, on both network backends, so the host's per-process open-file limit
  caps how many a guest can have open at once. smolvm raises the soft limit to
  the hard limit when a machine starts (on Linux usually 524288; set
  `LimitNOFILE` for a service). macOS caps one process at
  `kern.maxfilesperproc` files (10240 on a Mac with 8 GB) and only root can
  raise it, so a Mac machine holds about 9,900 connections at once. A connect
  past the limit fails in the guest with `EMFILE` under TSI; under virtio-net
  the guest's connection is reset and the machine log names the limit.
  Virtio-net also caps a machine at 65,536 open TCP connections
  (`SMOLVM_TCP_RELAY_CAPACITY`, 1 to 1,048,576 on the host process); a connect
  past it is refused and the machine log says so. Behind an egress interceptor
  or decider, 256 of a machine's connections wait for its answer at a time and
  the rest wait their turn. It caps a machine at 4,096
  open UDP flows (one per guest source port and destination; a flow closes
  60 s after its last datagram), because each holds a host UDP port that no
  other socket on the host can use meanwhile; a datagram that would open one
  more is dropped and the machine log says so. Outbound connections leave
  from the host's own local ports, which every machine on the host shares: a
  closed connection keeps its port for the TCP TIME-WAIT (60 s on Linux, 30 s
  on macOS, whose range is 16,384 ports), so a guest that opens and closes
  connections faster than the host can recycle ports sees `EADDRNOTAVAIL`.

## S3 mounts

S3 mounts are not a full POSIX workspace: symlinks are unsupported, and changes
to ownership, permissions (including executable bits), and timestamps are not
persisted. Copying a Git repository can therefore lose information even when
all regular-file contents match.

Complete directory listings can answer missing-child lookups locally until
the metadata TTL expires; inferred misses do not extend that lifetime, and a
zero TTL disables them. Local mutations update cached child names and fence
out older lookup/listing responses. Failed or incomplete listings are not
evidence of absence. External changes can remain hidden until the configured
TTL expires; this is not cross-mount coordination or locking.

File renames use the provider's server-side `CopyObject` operation followed by
source deletion, rather than downloading and reuploading the object. This
requires `CopyObject` support and is subject to its single-request object-size
limit; multipart copying and directory renames are not implemented. Renames
are not atomic: a failed source deletion returns an error, but both names may
exist. S3 errors embedded in a successful HTTP response are treated as errors
before attempting source deletion.

Writes are staged on the VM until a successful flush or fsync uploads them.
S3 cannot recover writes lost with the VM before they reach that boundary.
Handles on the same file share local staged bytes: a separate reader can see
pending writes without waiting for an upload, and closing one writer does not
discard another writer's staging state. This visibility is local to this
mount, not a durability guarantee or cross-machine cache coherence. Failed
uploads return an error and retain the staged bytes for retry while the mount
remains alive; failed downloads are not treated as empty file contents.
