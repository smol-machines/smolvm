# smol-nvidia

Experimental NVIDIA device for a trusted Linux x86-64 KVM guest. One VM per
process, one physical GPU per VM. The crate has no smolvm runtime dependency.

A VMM reserves `required_slots()` consecutive KVM slots and the guest
physical range [64 GiB, 128 GiB). Before starting vCPUs, call `install`
with the VM descriptor, first free slot, shared guest RAM descriptors and
a private broker socket. For addresses claimed by `handles`, reject reads
and forward writes to `write`. Treat a failed write as a device failure.

The bridge reserves 730 KVM slots. Up to 512 managed mappings share a
512 MiB allowance. With at least 8 GiB each of VM RAM and configured GPU
memory, another 512 MiB is available from the device budget.
Managed mappings may reuse a revoked physical range within
the same UVM registration at the same virtual address and length. The VMM
retains 1,024 such records. New mappings can still exhaust the 63 GiB
mapping range.

The bridge reserves 2 GiB of virtual address space for ordinary driver
windows in one KVM slot. Each window gets a fresh address.
Once the 2 GiB range is consumed, or if it cannot be registered,
new windows use individual slots. Managed memory and UVM semaphores
always use individual slots. With the pool enabled, they share the upper
61 GiB with overflow windows. Rebuild the VMM and use `required_slots()`
when updating the bridge.

For ordinary windows and UVM semaphores, the VMM replaces the backing
with an inaccessible guard before acknowledging revocation. The broker
can then serve other GPU requests while the VMM removes any dedicated
slot and releases its guard. The VMM finishes removal before reading the
next bridge command. Managed allocations retain the original ordering.
Their slot is removed before acknowledgement. Failure to revoke or
remove a slot aborts the VMM.

The guest tracks address placement for 24 processes, including the
producer when sharing CUDA tensors. Low address hints are spaced 40 GiB
apart to fit a 32 GiB CUDA pool after the initial 4 GiB range. The hints
reserve virtual addresses only. All processes share the same mapping
pool. The broker accepts 1,152 concurrent sessions. A process can open many
sessions, each requiring both a socket and a driver descriptor. Use a
host file descriptor limit of at least 4,096 for the full worker test.
The first control open in each address space verifies the broker ABI.
Later control and GPU opens keep the opener's socket namespace and defer
their handshake until the first broker request. Mapping descriptors use
their primary's connection. UVM opens still connect immediately. A broker
descriptor limit can therefore surface at first use of a deferred descriptor.
The broker rejects the new connection and continues serving existing sessions. Operations
that need additional descriptors can still fail until capacity returns.

Protocol 25 supports up to 24 live CUDA contexts per control session,
including the primary context. These contexts share the device and
address space. The guest uses the creating thread to associate setup
requests that lack a context handle. Tested with three threads creating
contexts alongside a primary context on NVIDIA 620.85.02. A full table
returns CUDA_ERROR_OUT_OF_MEMORY. Destroy a context before retrying.
The 24-context test used 730 broker sessions in a single VM.
Concurrent processes and VM memory limits can reduce that capacity.
Rebuild the guest, broker, launcher and VMM together. A supervised
broker returns the protocol version as its readiness byte after
isolation setup. The launcher checks it against `protocol_version()`.
When loading a VMM dynamically, compare its protocol version with
the launcher's before registering the broker path.

All contexts share 4,096 host pin leases including driver buffers. Below 8 GiB
of RAM the budget is one eighth of RAM capped at 512 MiB, with 256 MiB per
buffer. At 8 GiB the budget is 1 GiB and each additional GiB adds 256 MiB
until the budget reaches 4 GiB at 20 GiB. Above 20 GiB the budget is
one fifth of RAM, capped at 8 GiB. Starting at 8 GiB of RAM, a single
buffer can use the remaining pin budget. Every page counts toward the
budget, including partial pages. Rebuild the guest kernel, broker and
VMM together.

### Cooperative pause on a single R620 GPU

Protocol 31 supports pausing a trusted CUDA VM on Linux x86-64 and
resuming it on the same host. The application must coordinate the pause.
Reserve enough guest RAM for a copy of the GPU allocations.

1. In the guest, synchronize work, call `cuCheckpointProcessLock` and
   `cuCheckpointProcessCheckpoint`, then wait for a resume signal.
   All GPU clients must release their handles before the VM can pause.
2. Run `smolvm machine pause --name NAME` on the host.
3. Run `smolvm machine resume --cuda --name NAME` with the original
   driver bundle and memory budget, then signal the guest.
4. In the guest, call `cuCheckpointProcessRestore` and
   `cuCheckpointProcessUnlock` before continuing CUDA work.

See `tests/cuda-device/checkpoint.c` for the handshake. GPU VM branching,
portable export and cross-host migration remain unsupported.

### Selecting a GPU on resume

For a cooperative workload on a multi-GPU host, start with an explicit
full GPU UUID from `nvidia-smi -L`. Use an unpinned driver bundle.

```sh
smolvm machine run --cuda --cuda-gpu "$GPU_A" -d --name job -I "$IMAGE" -- /bin/job
# Wait for the guest to checkpoint CUDA and signal readiness.
smolvm machine pause --name job
smolvm machine resume --cuda --cuda-gpu "$GPU_B" --name job
```

Omitting `--cuda-gpu` on resume keeps the previous assignment. Changing
cards requires both UUIDs in the local inventory, R620 and matching PCI
device IDs. A pinned bundle cannot switch cards. The scheduler must
reserve enough free VRAM on the destination.

The application must pass the old and new UUIDs in a `CUcheckpointGpuPair`
to `cuCheckpointProcessRestore` after the VM resumes. Signal the destination
through an application channel such as the shared directory in the test.
A successful VM resume confirms the broker started. Check the guest's
restore result separately before accepting work. A guest restore failure
can occur after the VM has consumed its pause image.

Protocol 29 adds a driver profile for H100 SXM on R570. The broker selects
the ABI at build time from the resolved host driver and checks the GPU
model before accepting the R570 profile. Rebuild the broker, guest kernel
and VMM together. This profile has only been tested on 570.148.08.

H100 profile 2 requires matching guest and broker builds. The broker
queries the interrupt masks from a short-lived master object, releases
it, and reports only the ECC and NVLink bits at synchronization. The
guest emulates a 32-bit load at offset 0x94. It updates a guest-owned,
read-only page with the matching shadow bits and sequence number.
No physical register page or host telemetry page is mapped into the VM.
A mismatched H100 profile fails the guest handshake.

Protocol 28 sends contiguous pin requests of up to 256 pages through a
shared memory lane. The 13-byte frame carries the tag, header and first
page number. The broker reconstructs the list for the usual VMM checks.
Fragmented buffers, longer runs and busy lanes use the full socket list.

The crate builds the host bridge. Two components run separately.

* Build `native/smolnv.c` with `native/queries.h` into the guest kernel.
  The guest uses NVIDIA userspace libraries matching the host driver.
* Start one `native/broker.c` process per VM. Only the control channel for
  guest requests enters the VM. The KVM mapping socket stays host-private.

The guest uses the VirtIO socket device for control and KVM memory slots
for data. Use a dedicated test GPU. The broker does not
validate arbitrary GPU command streams, and a protocol failure can abort
the VMM. Do not run untrusted workloads or snapshot a live device.

## Building from this crate

On the GPU host, use a C compiler, `musl-gcc`, and an installed NVIDIA
driver with `nvidia-smi`. From this directory run

```bash
bundle="$(mktemp -d)/device"
bash build-device.sh "$bundle"
```

On a host with multiple cards, pass the full UUID as the second argument
to `build-device.sh`. List cards with `nvidia-smi --query-gpu=uuid --format=csv,noheader`.
The broker presents the selected card as `cuda:0`. A missing or ambiguous
assignment stops startup. Omit the UUID only on single-card hosts.
Assignment does not reserve a GPU or isolate workloads sharing the card.

The builder uses the system linker cache. To override it, set
`NVIDIA_DRIVER` to the installed libcuda.so.1. It must resolve
to a versioned file such as `libcuda.so.620.85.02`. Keep the bundle private
to this host. The supervisor compares the recorded library version with
the host driver reported by `nvidia-smi` before starting a broker.
Rebuild older bundles and rebuild after each driver update. This check
detects stale versions only. It does not establish support for a new ABI.

The launcher prepends the mounted driver directory to `LIBRARY_PATH` and
`LD_LIBRARY_PATH`. The bundle supplies `-lcuda` and `-lnvidia-ml` for guest
compilers. Triton defaults to the same directory even in images without
`ldconfig`. An explicit `TRITON_LIBCUDA_PATH` takes precedence.
When a workload lacks a writable home directory, the launcher defaults
`TRITON_HOME` to the private per-user VM cache if available. Explicit
Triton settings take precedence.

The host needs Landlock ABI 3 or later, headers defining
`LANDLOCK_ACCESS_FS_TRUNCATE`, seccomp filters and `close_range` with
`CLOSE_RANGE_CLOEXEC`. Before accepting requests, the broker limits file
reads and writes to the NVIDIA device nodes and installs a syscall
allowlist. The supervisor waits for confirmation before VM startup.
Rebuild older bundles for this handshake. The broker still needs NVIDIA
ioctls and access to GPU memory. Use only trusted guests and workloads.

## Running a VM

Enable the `supervisor` feature in the process that owns the VM lifetime.
The VMM can use the default features when it runs in a separate process.

1. Call `Broker::start(bundle)` as an unprivileged user on a long-lived
   thread. It resolves the assigned GPU and starts a broker with two private
   sockets. Linux kills the broker when that thread exits.
2. Pass `broker.bridge()` only to the host VMM for `install`. Forward
   guest connections to host vsock port 7001 to `broker.discovery()`.
   With libkrun use `krun_add_vsock_port2(ctx, 7001, discovery, false)`.
   Mount the driver directory
   `broker.guest_dir()` read-only at `/opt/smolvm-nvidia`.
3. Boot the modified guest kernel. Run `/opt/smolvm-nvidia/init` with the
   workload command and arguments. The smolvm agent provisions the three
   character devices before crun starts the workload as its configured user.
   Standalone guests without that setup need root to create the nodes.
4. After VM exit, call `broker.finish()` to check for cleanup errors.
   Dropping the handle on an error kills and reaps the broker and removes
   the sockets.

The default VM budget for local GPU allocations is 6 GiB. A host can
call `Broker::start_with_device_limit(bundle, 10)` for a 10 GiB budget
on a dedicated card with enough free VRAM. The experimental range is
1–256 whole GiB. The largest physical allocation tested so far is 13 GiB.
The limit does not reserve VRAM or cover driver overhead. Rebuild the host bundle
to cap CUDA and NVML totals at this budget. Free memory is bounded by
both available GPU memory and the VM's remaining budget. Frameworks
that size their caches as a fraction of total memory now use the smaller
guest capacity. Check that the fraction still leaves room for the model.

The VM supports up to 8,192 live GPU allocation handles, including IPC
imports. The handle limit allows at most 16 GiB of 2 MiB segments. Larger
blocks can use more VRAM. Each UVM session can reserve up to 256 GiB of
virtual addresses. The VM limit is 960 GiB across 24 workers. These limits
include empty pools and leave the physical GPU memory budget unchanged.

Protocol 16 accepts larger allocation and reservation requests. Rebuild the
guest kernel and broker together. The device exposes physical board inventory
(including the serial number when available) to the trusted guest. The
broker permits a single fixed InfoROM checksum query on the diagnostic object.

See the libkrun example in `tests/cuda-device` in the smolvm source tree
for the kernel build, VMM adapter and hardware tests.

The guest kernel source `native/smolnv.c` carries its own GPL-2.0 notice.
Cargo builds only the Apache-2.0 host bridge. NVIDIA driver binaries are
excluded from the package.

## Guest protocol

The standard VirtIO socket device carries a private stream protocol. An
integrator supplies host CID 2, port 7001, the KVM mappings described above
and the host-only bridge. No custom VirtIO device ID is required. The guest
driver and broker must be rebuilt together. This protocol targets Linux
x86-64 and the tested NVIDIA driver ABI.

Each device open creates a stream. Before sending an operation, the guest
writes eight bytes and waits for the broker to return the same eight bytes.

| Offset | Bytes (hex) | Meaning |
| --- | --- | --- |
| 0–3 | FF 53 4E 56 | Session marker and ASCII SNV |
| 4 | 1F | Protocol version |
| 5 | 03 | Required features, bit 0 memory windows and bit 1 event streams |
| 6–7 | 00 00 | Reserved |

Both ends require an exact match. Rebuild the guest kernel and broker
together. A mismatch closes the session. The handshake checks
compatibility only. It cannot authenticate a guest.
After the handshake, one-byte operation tags select fixed request and
response layouts in `native/queries.h` and `native/broker.c`. Event streams
retain their first-operation semantics. Data mappings and doorbells use
the KVM bridge. Incompatible changes to tags, payloads or the mapping
layout require a version bump and a new independent test vector.

Protocol 24 uses two-byte little-endian indices for channels, scheduling
groups and driver memory windows. The VMM receives the window role and
a separate mapping lease. Context IDs and GPU descriptor indices still
fit in one byte.

For pinned host buffers, tag 0xF8 precedes an eight-byte header. The
little-endian fields are a 16-bit registration index, an eight-bit GPU
descriptor index, eight bits of options and a 32-bit page count.
The socket carries one 32-bit page frame number per page. A memory lane
carries only the first number of a contiguous run of up to 256 pages.
Rebuild the broker, VMM and guest together.

Descriptor sharing (0x8D) works within a trusted guest. The
guest passes a dedicated NVIDIA control file over a Unix socket. The
broker retains the corresponding host descriptor and tracks the backing
allocation until its final reference closes. Only handles consume extra
quota when importing the same backing. Rebuild the guest and broker together.

The NVIDIA 620 export and import requests carry a count followed by
that many 16-bit local slot numbers. The broker validates the entire
batch before the driver call. Exports take up to 512 objects and return
one result. Imports take up to 128 objects and return one result per
object. The first status applies to the batch. Each result occupies 16
bytes. Attachment, surface and duplicate queries have no trailing slots.

Each exportable pool reserves up to twice the configured device budget
in 32 MiB entries, subject to the VM address reservation limit. Only the
original pool owner can replace a trimmed entry. Existing imports keep
their original backing and its memory charge until the last reference
closes. Duplicate queries compare the two live allocations in the same
client. Standalone descriptors cannot be replaced. Re-exporting imports
is unsupported. CUDA contexts stay in their original VM.

Protocol 25 can queue up to 29 ordered submissions for two channels of
the same owner. The broker publishes two 32-bit tokens at byte offset 8
before arming the counter. Bit 30 selects this mode. The upper 32 bits
hold a unique generation and the low 30 bits hold a leading one followed
by one bit per submission. The broker drains oldest first using its own
validated tokens. A full word or an unrelated token falls back to MMIO.

The first 128 bytes of the counter page hold the submission counter,
a 32-bit memory wakeup bitmap at offset 64 and a 32-bit enable flag at
offset 68. The broker sets the flag only after the VMM registers a KVM
ioeventfd for 32-bit writes at doorbell offset 0x98.
The remaining 31 slots each hold one synchronous memory request, including
CUDA IPC export and import. Since protocol 26 the slots also carry 58-byte
UVM migration requests. Shorter range operations stay on the socket.
The control stream and its UVM partner use
offset `128 * (1 + control_id % 31)`. The slot selects storage only.
A one-byte wakeup (0x8F) on an established
stream binds the burst to that stream. The broker copies each request,
validates it with the same code as a socket request, then publishes the
reply. The guest waits for completion before returning to the driver.

The protocol supports up to 2,097,152 page numbers per registration. The
guest, broker and VMM must agree on the expanded layout.
The protocol uses bit 0 of the pin options for GPU caching and bit 1 for
read-only registrations. Other bits are invalid. A read-only pin uses
a read-only host alias and GPU mapping for every span, including the
partial pages of an unaligned buffer. Rebuild all three components together.

The guest pairs the unified virtual memory (UVM) stream with its control
stream. Successful address space registration returns a four-byte status
and an eight-byte generation assigned by the broker. The guest echoes
that generation on the control stream (0x8E), which receives a one-byte
acknowledgement. Pairing requires the current registration, a live root,
and matching address space ownership. A rejected pairing leaves the
ordinary per-stream path available.

After a socket wakeup establishes the slot owner for a confirmed pair,
the guest can resume an idle slot without sending another socket message.
It publishes the request, atomically sets the slot bit and writes the
doorbell. The broker drains the bitmap and rechecks the saved registration
generation and live pairing before dispatch. Replacing either stream or
changing the slot owner requires another socket wakeup. Without ioeventfd
the guest continues to wake idle slots over the socket.

A continuation can select the confirmed partner with the MEMORY_PEER
state. The broker resolves that partner from the initial stream on each
switch. The guest cannot specify a destination descriptor. The broker
handles memory requests from the same poll in rounds, servicing one
operation per occupied slot before revisiting any slot. Each slot accepts
up to 32 requests and waits up to 12 µs for a continuation. After 200 µs
the broker stops waiting across the batch and finishes outstanding requests
before accepting new connections. Driver calls can take longer.
Workers that collide on a busy slot use the socket before posting.
The guest spins for up to 250 µs on IPC, pin registration and range creation or release,
and 80 µs otherwise, before sleeping between checks.
A failed or timed-out submission disables that slot for the VM and fails
the submitting stream. The guest never retries an ambiguous operation.

Run the broker compatibility test on a dedicated host with a rebuilt
bundle in `SMOLVM_CUDA_DEVICE_DIR`.

```sh
cargo test -p smol-nvidia --features supervisor broker_wire_contract -- --ignored
```
