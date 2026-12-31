# NVIDIA guest device prototype

This experiment runs a stock NVIDIA libcuda inside a disposable Linux x86-64
microVM. Use only a trusted test
image and a dedicated test GPU. The broker exposes real driver operations
and has had no security review. Do not run untrusted tenants.

The standard Linux x86-64 package shares one guest kernel between CPU and
GPU machines. To test an unpacked distribution on a single-GPU host with
CUDA development headers, run `bash tests/cuda-device/check-bundled.sh /path/to/package`.
On R620 the test also checkpoints a CUDA process twice, first restoring
immediately and then waiting four seconds before restore. It verifies 64 MiB
per round and runs a kernel with the original handles inside the same process.
A separate run pauses the whole VM between checkpoint and restore, then
resumes it on the same host. It checks that live handles block pause and
that resume requires explicit GPU access. Reserve guest RAM for the copy.

For an A → B → A test, supply two distinct full UUIDs from matching R620
cards on the same host. The test checks each UUID through CUDA, runs a
kernel using its original handles and verifies every word. Without a second
UUID it exercises the remap API on one card only.

```sh
bash tests/cuda-device/check-bundled.sh /path/to/package "$GPU_A" "$GPU_B"
```

The source-build instructions below are for device development.

The guest kernel translates selected NVIDIA device requests into messages
over a dedicated vsock connection to host port 7001. The VMM forwards
each connection to the broker's discovery socket. The first control open
in an address space checks the broker ABI. Subsequent control and GPU
descriptors connect on their first broker request. Mapping descriptors
use their primary's connection. A control descriptor also permits one
additional discovery client for CUPTI. It can query device properties and
timing but cannot create compute channels. One bounded event loop
serializes registration and cleanup. UVM resolves the synthetic client
identifier to the live control descriptor and address space in that broker.
The broker selects host ioctl numbers and buffer layouts locally. Both ends
use the tables in queries.h. This prototype assumes one GPU per guest and a
matching driver ABI. The broker maps the real driver objects in its own address space. By default guest
mappings are diagnostic traps. The H100 guest emulates a masked error
status load and provides a read-only guest copy of its shadow. No host
register page or telemetry page is mapped into the guest.
The bridge build adds queue submission, pinned memory and event polling.

## Reproduce

On Linux x86-64, `bash tests/cuda-device/check-host.sh` runs the broker
and protocol checks without KVM, CUDA or a GPU.

For the device, start in the repository root on a dedicated test host.
Install the [Linux build dependencies](../../scripts/build-libkrun-linux.sh),
`shasum`, `patch`, `musl-gcc` and the Rust x86-64 Linux musl target.
Start with `SMOLVM_AGENT_ROOTFS` pointing to an existing x86-64 agent rootfs
(see [build-agent-rootfs.sh](../../scripts/build-agent-rootfs.sh)). The
commands below update the agent in a private copy. The build scripts
extract the two pinned revisions into new
directories. The firmware build downloads and verifies the kernel tarball.
Set `JOBS` to limit its parallelism.

```bash
git submodule update --init libkrun libkrunfw
build=$(mktemp -d)
cp -a "${SMOLVM_AGENT_ROOTFS:?}/." "$build/agent"
export SMOLVM_AGENT_ROOTFS="$build/agent"
cargo build --locked --profile release-small -p smolvm-agent --target x86_64-unknown-linux-musl
install -m 0755 "${CARGO_TARGET_DIR:-$PWD/target}/x86_64-unknown-linux-musl/release-small/smolvm-agent" \
    "$SMOLVM_AGENT_ROOTFS/usr/local/bin/smolvm-agent"
export FW="$build/fw" BRIDGE_DIR="$build/krun"
bash tests/cuda-device/build-firmware.sh
bash tests/cuda-device/build-bridge.sh
export SMOLVM_LIB_DIR="$FW/runtime/lib64"
ln -s "$BRIDGE_DIR/target/release/libkrun.so" "$SMOLVM_LIB_DIR/libkrun.so"
ln -s libkrun.so "$SMOLVM_LIB_DIR/libkrun.so.2"
export LD_LIBRARY_PATH="$SMOLVM_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --locked --release --features cuda-device --bin smolvm
export SMOLVM="${CARGO_TARGET_DIR:-$PWD/target}/release/smolvm"
bash tests/cuda-device/run.sh
```

Keep the build directory while using this runtime. Rebuild the guest
firmware with the CLI and VMM when upgrading from an earlier preview.
Both run and restart check the VMM and guest protocol before starting
the broker. Older firmware lacks the required ABI marker.

To override automatic
libcuda discovery, set `NVIDIA_DRIVER`
to the host path. Run subsequent probe commands from `tests/cuda-device`
unless otherwise indicated.
Run unprivileged on a host with KVM, nvidia-smi and one NVIDIA GPU. Only the
guest creates character devices. Never use the --guest argument on the host.

## Current result

Run `bash check-discovery.sh` with the same environment. Optionally set
`REFERENCE_RUNNER` to an executable accepting a directory and binary name
that runs the supplied binary under nvproxy and prints the GPU properties.
The same CUDA API checks run on the host, in nvproxy and in five fresh VMs.
The discovery image also copies `libnvidia-ml.so.1` from the directory
containing `NVIDIA_DRIVER`. The probe checks that NVML and CUDA enumerate
one GPU with the same UUID. PyTorch uses NVML to count devices even when
the CUDA runtime already has a working context.

On an RTX 5070 Ti with driver 620.85.02, cuInit and cuDeviceGetCount
succeeded on all three paths. All five VMs reported the same device name,
70 SMs and compute capability 12.0. The native and nvproxy probes
report 16,673,079,296 bytes. The default guest budget is 6,442,450,944 bytes.
Each run checked three host mappings, their cleanup, UVM registration,
the private address spaces and 208 sequential root client lifetimes.
The probe also opens 64 idle descriptors after discovery, issues a card
query through the last descriptor and checks that peak broker slots stay
below 64. The broker allows 1,152 simultaneous connections and reuses
closed slots with fresh client IDs. No guest mapping
was accessed during these calls.

The probe supports one opaque 332-byte legacy GSS command used by stock
driver initialization. Its contents are unvalidated. The broker fixes the
command, object and size and limits it to one request after address space
allocation. Only use this prototype with trusted workloads.

Without the bridge, `bash run.sh context` is a diagnostic attempt at
primary context creation. It cannot complete with trap-only mappings.

Use `bash run.sh memory` to add a KVM memory test to the same context
attempt. Before the new system allocation is mapped for GPU use, the
broker temporarily registers its first page in a separate disposable KVM
VM. A tiny real-mode guest reads a byte written by the broker, inverts it
and writes it back. The broker checks the result, unregisters the page
and restores the byte. This passed in all five runs. The command still
returns failure when context creation fails. This test covers ordinary
system memory only. It does not install pages into the smolvm guest,
test GPU coherence or exercise register mappings.

## Test shared memory inside smolvm

Use the runtime built above. To use existing checkouts instead of initializing
submodules, set `KRUN` and `KRUNFW` to absolute paths containing the pinned
commits before running the build scripts.

Rebuild the CLI with `cuda-device` and libkrun together. The CLI
registers the private socket on the VM context using the test extension
`krun_set_nvidia_bridge_v2`. Before boot the CLI checks the supervised
broker's readiness byte against its own protocol version and passes
that version to libkrun. An old adapter, broker or version mismatch
stops the GPU launch before the first device mapping. The guest kernel
is checked separately when opening the device. Ordinary VMs do not
require the extension.

```bash
bash run.sh bridge
bash run.sh compute
```

The broker sends descriptors for private NVIDIA allocations to libkrun
over a private host socket. The VMM reads its reservation size from the
bridge (728 individual slots, one shared window region and one submission
counter). The broker and VMM
check their lease layout at setup. Install and drop commands carry a 16-bit
index so pin leases and KVM slots can coexist above index 255. Rebuild
the kernel, broker and test VMM together. The test driver checks
bidirectional CPU visibility at the userspace address of the 41 MiB
allocation before UVM binds it. The VMM revokes each mapping before the
broker releases its allocation. All contexts share the slot pool. Up to
4,096 pinned buffers share one VM-wide pin budget. The guest names a buffer
by its role within the context. Workers can use the same driver indices for
queues, system buffers and their 2 MiB UVM semaphore pools. The
broker adds NVIDIA's multi-process sharing flag as nvproxy does. It
translates NV_WARN_NOTHING_TO_DO on the first MM initialization in
this mode to success. UVM maps the semaphore directly in the VMM,
without replacing existing mappings.

The worker test starts four independent processes in one VM. Each holds
three 4 MiB pinned buffers and fills a device buffer with a distinct value.
The supervisor waits for all four before allowing readback. Each worker
checks synchronous and asynchronous copies. A fifth runs after all
four exit. The checker requires slot reuse, fresh guest physical
addresses and release of every mapping.

The VMM maps ordinary driver windows into a reserved 2 GiB range and
replaces each released window with inaccessible pages. KVM tracks changes
to the backing mappings through the [userspace memory region API](https://docs.kernel.org/virt/kvm/api.html#kvm-set-user-memory-region).
`check-window.c` exercises that path with a real KVM vCPU and two memfds.
It checks that stale reads and writes fail, the adjacent window still
works, and the allocator never wraps into a retired address.
For a dedicated slot it checks that the old page rejects both reads
and writes immediately after the broker receives the drop reply, while
the host address remains reserved. After the same slot and host address
are reused, a stale write to the old guest address exits as MMIO and
leaves the new backing untouched.

With 15 readers exiting during IPC on the RTX 5070 Ti, two runs with the
shared region took 776 and 807 ms. A run with individual slots between
them took 1,336 ms. Across all 384 mapping revocations, the broker waited
115 and 119 ms for the VMM with the region and 977 ms without it. These
waits include the final teardown after the timed reader loops.

On an RTX 5070 Ti with driver 620.85.02, four concurrent PyTorch workers
each ran 32 matrix products of size 1,024 by 1,024 and verified the final
result in both nvproxy and the VM. The VM released all 28 pins and 96
mappings. The VM used 175 simultaneous broker connections.

For sustained throughput, each process ran 512 FP32 `torch.mm` calls per
round on preallocated 1,024 × 1,024 matrices, synchronized CUDA, checked
the result and waited for the others. Time spans the first worker's start
to the last worker's synchronization, excluding process and model setup.
Two runs in opposite order gave these times for 2,048 products per round.

| Backend | First timed round (ms) | Median of next five (ms) |
| --- | ---: | ---: |
| nvproxy | 179 / 181 | 180 / 181 |
| smolvm test device | 406 / 208 | 182 / 182 |

The second smolvm run also had a 246 ms second round. These results
describe overlapping matrix work on one GPU. Small kernel launches
still have higher overhead in the VM.

The eight-worker CLI stress test launches 12 groups of eight independent
processes in one VM. On the same GPU it released 676 pins and 2,328
mappings including the final replacement process. Requests that need
a new connection fail at the 1,152-session limit. A worker can consume more than
one connection, and all workers share the device, pin and mapping limits.

For a PyTorch comparison, run `parallel-matmul.py` in a fresh VM and
nvproxy sandbox on the same dedicated GPU, one after the other. Use
12 GiB of VM RAM and 10 GiB of GPU budget. Eight processes initialize
independently and signal readiness before timing. Each performs 256 FP32
products per round and verifies every element of its final matrix.
The script reports six rounds and the median of the last five. The
interval runs from the first worker starting to the last worker finishing
GPU synchronization. It excludes import, initial compilation and checks.
Two runs in opposite order on the RTX 5070 Ti gave median times of
181.08 and 180.04 ms in smolvm versus 180.94 and 179.36 ms under
nvproxy. The VM used four vCPUs. The reference ran on this host with
the nvproxy unsupported-driver override. These are single-GPU results.

For the stream-ordered allocator run `parallel-matmul.py --async-pools`
with eight vCPUs, 24 GiB guest RAM and a 10 GiB GPU budget. Each of 16
processes checks its allocator, runs 64 FP32 matrix products (512 × 512)
with ReLU per round, verifies every element against a worker-specific
value and clears its cache. Verification and cache clearing are outside
the timed interval. The table reports the median of rounds 2–12 on the
same RTX 5070 Ti with driver 620.85.02 and the nvproxy driver override.

| Backend | Median group time | Warm round range |
| --- | ---: | ---: |
| nvproxy, two runs | 23.50–23.55 ms | 22.96–23.96 ms |
| Guest before mailbox change, one run | 136.01 ms | 39.56–138.14 ms |
| Guest with mixed-channel fallback and session filtering, two runs | 33.44–33.65 ms | 32.53–34.93 ms |

The earlier guest slowed down partway through the run. The size of the
improvement depends on when a channel monopolizes the eventfd. Both
updated guest runs released all 112 pins and 400 mappings. Repeating the
original eight-worker benchmark after this change gave 181.70 ms in the
guest and 181.76 ms under nvproxy. The guest
still takes about 42% longer than nvproxy on the 16-worker workload.

For a larger run use `parallel-matmul.py --async-pools --workers 24`
with 8 vCPUs, 30 GiB guest RAM and a 12 GiB GPU budget. Rebuild both
the guest kernel and the broker. On the RTX 5070 Ti with NVIDIA 620.85.02,
the old broker reached all 768 slots and failed during initialization
at 20 workers. The new limit is 1,152 simultaneous sessions. One run per
backend with the same nvproxy driver override gave these warm medians.

| Workers | Peak guest sessions | Guest | nvproxy |
| ---: | ---: | ---: | ---: |
| 20 | 900 | 52.40 ms | 29.72 ms |
| 24 | 1,080 | 64.49 ms | 35.76 ms |

A subsequent paired 24-worker run compared eager and deferred guest
connections with the same broker. Peak sessions fell from 1,080 to 312
and total connections from 1,152 to 384. Warm medians were 53.76 and
54.80 ms respectively. After reserving watch connections before event
allocation the repeat measured 54.12 ms with the same 312 peak sessions.
All three runs released 168 pins and 600 mappings. The
change reduces host descriptor use. The 24-worker layout limit remains.

After restricting polling to active event watches, the 24-worker median
was 56.74 ms. At 16 workers the paired runs took 40.21 ms before and
34.08 ms after. The baseline was slower than in
earlier tests. The broker reuses the list on submission-only turns and
rebuilds it after session changes. It checks ownership before delivery.

For concurrent submissions, the broker now skips roots whose issued
tokens cannot match. At 24 workers the warm medians fell from 56.82 to
54.07 ms and from 58.44 to 55.85 ms in two paired runs with reversed
order. Both pairs used the same guest kernel with the NVML fabric fix.
The nvproxy number above is from the earlier run. The binding test covers
mask collisions, duplicate tokens and invalidation after a control request.

The 24-worker run released 168 pins and 600 mappings. These are small
matrices. The number of workers that fit varies with the number of open
files, CUDA contexts, pinned buffers and model size.

The 620 driver requests the same low virtual addresses in each process.
The guest steers additional address spaces past those hints with two
no-access reservations at 8 GiB and 1 TiB. These add 40.5 GiB per additional
worker slot, up to 931.5 GiB for the twenty-fourth process,
until exec or exit without allocating RAM for the ranges.
Independent processes can reach the same anonymous mapping address even
with different randomized starting addresses. At the first control open,
the guest checks the next available range and reserves address space only
when needed to keep worker starts at least 8 GiB apart. The same check
covers forked workers. Reservations use MAP_FIXED_NOREPLACE and can affect
workloads with a low virtual address space limit. These reservations are
hints. Explicit or unusually large mappings can still collide and the
broker refuses overlaps. Forking after CUDA initialization is unsupported.

The toolkit probe `share_fd` uses two independently initialized CUDA
processes. The producer releases its mapping and allocation handle before
sending the exported descriptor over a Unix socket. The receiver closes
the descriptor before mapping the import and checks the final word.
The same processes keep one pool open for 21 cycles of 4, 130, 66, 4 and
130 MiB allocations. After each exchange the producer frees the allocation
and trims the pool. The receiver checks and changes a different word per
32 MiB backing object. A distinct value each round detects stale imports.
The 130 MiB case needs five objects in one import. With
`CUDA_TEST_MANY_IPC=1`, the test also shares 130 objects (4,160 MiB) under
a 10 GiB budget, crossing the 128-object import limit in two calls before
reusing the same pool for 4 MiB.

The first cycle warms up the pool. For the next 100 exchanges the
producer times allocation through trim, including the socket handoff,
both processes' data checks and synchronization. The separate 4,160 MiB
case is excluded. Two runs per backend in reference–guest–guest–reference
order on an RTX 5070 Ti with driver 620.85.02 gave these times. The guest
used a 10 GiB GPU budget and the reference used nvproxy's unsupported
driver override.

| Pool exchange | smolvm | nvproxy |
| --- | ---: | ---: |
| Median | 1.42–1.55 ms | 1.02–1.10 ms |
| p95 | 2.04 ms | 1.55–1.56 ms |

The NVIDIA 620 driver uses up to twice the device budget for pool
address reservations. On the RTX 5070 Ti, the 130 MiB probe passed
with 6, 10 and 16 GiB budgets. A 32 GiB spacing could overlap the next
worker's initial range at 16 GiB. Larger pools can still collide.

Channel notifications use a four-byte write at offset 0x90 of the
synthetic notification page. Offset 0x98 wakes the separate memory path.
The broker matches each channel token to one live, scheduled channel
registered with UVM.

The VMM and broker share a private mailbox. A lone vCPU uses the primary
slot. A concurrent writer can claim one of 31 other slots while the first
writer waits for acknowledgement. One socket byte wakes the broker for a
batch of pending bits. Each caller waits for its own result. A slot stays
reserved until that caller observes success. When all slots are occupied,
the next caller waits for the primary slot. Rebuild the broker and VMM
together for the new private page layout.

After validating a primary submission, the broker can arm a shared
counter before waking the guest. Subsequent launches on that channel
can bypass MMIO immediately.
When copies and launches alternate on two channels of one owner, the
broker can queue their order in a shared word. It drains queued work
before handling another mailbox token or a control request. The mapped
probe alternates 512 copies and kernels, checks the output of each, then
runs a single channel again. Rebuild all components for protocol 29.

The broker counts submissions on one channel in windows of at least
96 launches. If fewer than eight used the mailbox, the shared counter
is handling most of the traffic and the count resets. Otherwise the
broker requests a private KVM eventfd on a mailbox submission once the
threshold is reached. The eight mailbox posts can be interleaved with
counter deliveries. KVM signals the eventfd only for writes matching the
exact address, width and token. The guest can then continue before the
broker rings the doorbell. Each event counts as one submission. A single counter
cannot order different tokens, so only one token uses this path. The
broker drains pending signals before serving another token. Before
processing control requests it unregisters the eventfd and drains any
remaining signals. The count toward 96 persists across mailbox sleeps
until another channel or control activity interrupts it. Validation still
starts fresh after each sleep. Eight consecutive mailbox submissions
on a different token move the fast path to that channel. The broker
unregisters and drains the old eventfd before registering the new one.
If eight competing submissions arrive without a handoff, the broker
drains and removes the eventfd so mixed traffic can share the mailbox.
The broker narrows its search to sessions with local windows and UVM
bindings. Control requests and session teardown invalidate those lists.
If KVM declines registration, the mailbox
remains in use. No host register page is mapped into the guest.

The toolkit test alternates two live processes for seven bursts each,
both with and without exec after fork. Neither process initializes CUDA
before the fork.
Each burst launches 1,024 affine kernels and synchronizes once. Both
workers then submit concurrently for eight groups of 32 paced launches.
They take turns allocating and freeing 16 MiB during each group.
The test checks all 65,536 outputs per process and requires fast delivery
for at least 75% of the alternating launches after discounting the extra
512 submissions. Timing excludes the first burst and the concurrent phase.
On one RTX 5070 Ti, two baseline VM runs gave one worker 2.1–2.2 µs per
launch and the other 29.5–29.8 µs. After handoff both workers measured
2.4–2.7 µs across three VMs. A reference nvproxy run measured about
1.4 µs for both. These are per-worker medians for alternating bursts.

The concurrent phase reports each worker's p50, p95 and p99 for 256
launches including synchronization. It excludes the deliberate 50 µs
delay and the issuing worker's allocation time. When two channels alternate
within 160 µs, the broker waits up to 80 µs for the next handoff. It still
revalidates every channel change. Seven CLI runs per build on one RTX
5070 Ti gave the following medians across worker percentiles. CPU time
is the median for the entire broker process, including setup and teardown.

| Concurrent phase | Previous | Longer handoff wait |
|---|---:|---:|
| p50 | 76.8 µs | 69.2 µs |
| p95 | 112.8 µs | 92.2 µs |
| p99 | 124.8 µs | 124.1 µs |
| Broker CPU per run | 422 ms | 434 ms |

In separate toolkit comparisons with exec and fork, nvproxy measured
58.8–59.1 µs p50 and the VM measured 68.3–69.1 µs. The short runs show
overlapping CPU times and no clear p99 improvement.

During a burst the broker publishes the active channel token in a
separate shared page. The guest kernel checks for the 620 driver's
common two-byte `mov %edx,(%rax)` at offset 0x90. It verifies both bytes
and the destination on every fault. Other forms use the Linux x86 decoder.
The guest increments the counter only for a matching token with fewer
than 32 requests pending. Other tokens, a full counter or a failed
atomic update use
the MMIO path. An unsupported instruction form falls back to the
original synthetic KVM mapping. The broker checks the count against
its own active token and applies the same validation to each submission.
It disarms and drains the counter in one atomic exchange before it can
sleep or change channels. The guest cannot access the private mailbox.

The broker checks channel ownership on every notification and queries
the driver for the token on each new burst or token change. A cached
reply covers at most 32 notifications or 200 µs. The broker normally
waits up to 80 µs after a mailbox wakeup and 28 µs during a burst.
For successive deliveries on the same channel it uses 80 µs for gaps
from 28 to under 64 µs and 128 µs for gaps from 64 through 160 µs.
With eventfd active it checks the shared counter every iteration and
reads the eventfd on the first empty check and every 16th empty check
thereafter. After a second delivery in the same eventfd burst, it uses
the longer 80 µs window to cover gaps between training launches. It
checks for other work every 200 µs and yields after at most 16 intervals
or 32 deliveries. A single delivery retains the previous idle policy.
This can spend more host CPU during intermittent bursts.

The broker drains and disarms the counter before handling a new mailbox
token. Every 200 µs the mailbox loop checks for pending work with a
nonblocking poll. Only an empty poll permits continued waiting, up to
32 intervals. The driver's validation expires independently. Longer
initial polling can cost more CPU on isolated submissions.
This validates the notification only. It does not validate GPU commands
inside the queue. Run only trusted probes in the disposable VM layout
without snapshots or forks.

The guest pins original user pages with write access. Only the VMM
holds the RAM descriptors. It translates guest page numbers against
the VM's low and high RAM regions, excluding the x86 MMIO hole. It maps
the selected pages into a contiguous range for the NVIDIA OS descriptor.
All contexts share 4,096 pin leases including driver buffers.
Below 8 GiB of guest RAM, a single buffer is limited to 256 MiB and the
total to one eighth of RAM capped at 512 MiB. At 8 GiB the budget is
1 GiB and grows by 256 MiB per additional GiB up to 20 GiB of RAM.
Above 20 GiB, the budget is one fifth of RAM capped at 8 GiB.
At 8 GiB and above, one buffer can use the remaining
budget. CUDA rounds the start and end of a registration to page
boundaries, so a 512 MiB allocation from malloc can span 131,073 pages.
All pages count toward the aggregate limit.
The broker checks the advertised limit before forwarding each request.
The VMM checks its own leases before creating an alias. Only page numbers for the
requested length cross the broker socket.
The guest, broker and VMM use the exact length for each mapping and its
release. Rebuild the guest kernel, broker and VMM together.
The broker limits local GPU allocations to 8,192 live handles and 6 GiB
total by default. The host can set a different aggregate budget.
Protocol 16 accepts budgets up to 256 GiB. The 8 GiB spacing hints
above can be insufficient for larger
multi-process allocations.
It supports the observed 620 driver allocation
profiles. Other configurations may fail.

On a dedicated GPU with at least 10 GiB free, run
`CUDA_TEST_LARGE_CACHE=1 bash check-cli.sh`. The test allocates an 8 GiB
cache, rejects an additional 3 GiB under a 10 GiB budget, verifies two
words 4 GiB apart, then frees and reallocates the cache.
With at least 14 GiB free, add `CUDA_TEST_EXTENDED_CACHE=1` to repeat
the check with a 13 GiB cache and a 14 GiB budget. With at least 18 GiB
free, set `CUDA_TEST_WIDE_CACHE=1` to allocate 17 GiB with an 18 GiB budget.
The RTX 5070 Ti ran the first two tests only.

CUDA stream-ordered pools reserve GPU virtual address space before they
allocate physical memory. The 620 driver requested about 31 GiB for the
default pool on a 16 GiB card. At a 10 GiB budget each worker reserved
20 GiB, so 16 workers exceeded the previous 256 GiB aggregate limit.
The broker allows 256 GiB per UVM session and 960 GiB per VM. Large
reservations can still collide. With CUDA_TEST_MANY_IPC=1, workers-pools
checks 16 concurrent 4 MiB allocations, data integrity and process restart.
Running the same binary with `--stress` at a 16 GiB device budget passed
12 groups of 16 and one replacement process. The guest released 1,348
pins and 4,825 mappings.
The broker maps whole allocations into nonoverlapping subranges and
requires an exact match to unmap one. Physical limits still apply.

`toolkit/wide.c` compares reported capacity against nvproxy when the VM
budget exceeds physical memory. After an oversized allocation fails, it
maps distinct 2 MiB blocks at both ends of a 96 GiB virtual range and
verifies the first and last words in each. Both backends reported
16,673,079,296 usable bytes on the RTX 5070 Ti. This probe exercises
sparse addressing and error recovery. It does not allocate 96 GiB of VRAM.

The last test in `check-toolkit.sh` writes distinct words 4 GiB apart
in one allocation. It expects CUDA out-of-memory errors for a 7 GiB
request and for exceeding the aggregate budget, frees a buffer,
retries and checks both words. Run with at least 6 GiB free on
the dedicated GPU.

When reporting an allocation failure, PyTorch queries NVML for memory
held by the current process. The guest groups live device allocations by
guest process across sessions. Both enumeration and memory lookup require
the caller's effective UID and PID namespace. The guest never requests
host PIDs. This covers the observed NVIDIA 620 compute class and excludes
managed and pinned memory. The detached CLI test checks two simultaneous
processes before and after restart for root and UID 1000.

On the RTX 5070 Ti, a parent monitoring two PyTorch workers with 512 MiB
and 1 GiB allocations saw 734 and 1,246 MiB including context overhead.
The guest reported each worker's own PID. In this run nvproxy returned
two entries with PID 1 and 1,980 MiB each while both workers were live.
The two backends agreed on the single remaining worker's usage.

The toolkit probe checks that after a rejected
allocation, adding and freeing a 256 MiB buffer changes the reported usage
on both backends. A 32 GiB PyTorch request on the RTX 5070 Ti raised
`OutOfMemoryError` and a subsequent GPU reduction succeeded on both.
With a 2 GiB guest budget the toolkit also checks that CUDA and both
NVML memory APIs report the assigned total, track a 256 MiB allocation
and recover the original free count after release.

For concurrent PyTorch recovery, run `python allocation-recovery.py` in
a 4 GiB GPU budget VM and on the nvproxy reference. Repeat in fresh
processes with `PYTORCH_ALLOC_CONF` set to `backend:native`,
`expandable_segments:True` and `backend:cudaMallocAsync`. A second worker
holds 1.5 GiB. The guest requests 3 GiB four times while the worker is
live. The reference requests twice the reported device size or 32 GiB,
whichever is larger, to trigger an error without filling the physical GPU.
This compares recovery behavior, not identical quota enforcement.

On the RTX 5070 Ti with PyTorch 2.10 and the nvproxy driver override,
all six runs raised the expected OOM, preserved both workers' tensors
and filled a 3 GiB allocation after worker exit. The guest async allocator
reported 1.88 GiB free before trimming and 3.63 GiB afterwards. A separate
guest run succeeded on the 3 GiB retry without trimming. The pool can
reuse memory that CUDA no longer counts as free.

## Local CLI integration

Like [virtio-nvgpu](https://github.com/nestrilabs/virtio-nvgpu/blob/dev/ARCHITECTURE.md), this
prototype keeps NVIDIA userspace in the guest. Our transport uses a
forwarded socket and the KVM bridge above. It does not implement the
virtio-nvgpu wire protocol.

After building the test runtime above, run from the repository root
as an unprivileged host user with a dedicated GPU. The smoke test needs
`musl-gcc`, CUDA and NVML headers, and the host's NVIDIA driver libraries.
Set `CUDA_HOME` if the toolkit is outside `/opt/cuda`. Use the Cargo
target directory from your build if you override the default.

The host must support Landlock ABI 3 or newer, seccomp filters and
`close_range` with `CLOSE_RANGE_CLOEXEC`. Install Linux headers that
define `LANDLOCK_ACCESS_FS_TRUNCATE`. The smoke test checks that the
broker policy denies ordinary file access, new sockets and executable
mappings while allowing access to the NVIDIA control device. The CLI
requires a broker built with the readiness handshake and aborts startup
if the broker cannot install its restrictions.

For release validation, set `SMOLVM_STANDARD` to the absolute path of
a second CLI built without the device feature. The test opens the same
state directory with both CLIs and checks that the standard build refuses
GPU pause, branch, checkpoint and restart. Keep the binaries in separate
directories.

```bash
cargo build --release --locked --bin smolvm --features cuda-device
export SMOLVM="${CARGO_TARGET_DIR:-$PWD/target}/release/smolvm"
bash tests/cuda-device/check-cli.sh
```

For an existing Linux x86-64 glibc rootfs with your application installed,
build a private driver directory once per driver version.

```bash
bundle="$(mktemp -d)/device"
bash crates/smol-nvidia/build-device.sh "$bundle"
SMOLVM_CUDA_DEVICE_DIR="$bundle" "$SMOLVM" machine run --cuda \
    --cuda-vram-limit-mib 8192 --mem 16384 \
    -I /absolute/path/to/rootfs -- /bin/your-workload
```

This assigns an 8 GiB GPU allocation budget and 16 GiB of guest RAM.
The same command accepts an absolute path to a trusted local `docker save`
archive. Include `crane` in the agent image for layer extraction. Omit the
command to use the image's ENTRYPOINT and CMD. Explicit commands replace
both. The guest agent gives the NVIDIA device nodes to the workload UID
from the image or `--user`. Rebuild the agent and driver bundle for non-root
workloads. Registry images are supported. Run `bash check-registry.sh`
with the same build, driver bundle and a networked agent with trusted CA
certificates to check a pinned NVIDIA image, UID 1000 and a cold restart.

Run the CLI suite on a dedicated single-card host. It checks both automatic
selection and an explicit UUID, including rejection of a missing GPU before
broker startup. The binding test simulates a reordered multi-card inventory.

The CLI test checks that a missing or mismatched `driver-version` file
prevents the broker from starting. Use `build-device.sh` to regenerate
the bundle after a driver change. For detached VMs, stop them first,
move the previous directory aside and build at the original path.

Foreground runs stop the VM before shutting down the broker so that
the VMM can release its GPU mappings safely. With strace installed, the
CLI suite checks for a VMM abort even if the guest returned success.

The CLI test also kills a foreground owner while a worker holds GPU
memory and checks for broker and VM exit. A SIGKILL can leave inactive
socket files in the owner's private temporary directory.
The detached test also kills the broker while a non-root process owns
256 MiB of GPU memory. It waits for the VMM to exit, cold-starts the same
machine and verifies allocation, write and readback from a second process.
The workload starts over and loses any data held only in GPU memory.

The test device accepts 1024–262144 MiB in 1024 MiB increments and
defaults to 6144 MiB. The limit requires the host bundle. Rebuild the
bundle after updating the broker so memory queries respect this budget.

The CLI starts one broker, mounts the matching driver libraries read-only
and runs the command through a static device initializer as the workload user.
The guest kernel connects directly to the broker over vsock. Rebuild
the CLI and guest kernel together when upgrading from the Unix socket
relay. Keep the driver bundle private and
remove it after testing. Untrusted workloads are
unsupported. A source build without the packaged runtime refuses an explicit `machine run --cuda` without a
host bundle. Builds without the feature cannot launch CUDA workloads.

### Detached local jobs

Use a new, non-default name and a trusted, long-running command. Rebuild
the patched VMM first. It selects shared RAM automatically for the device.

```bash
export SMOLVM_CUDA_DEVICE_DIR="$bundle"
"$SMOLVM" machine run --cuda -d --name inference \
    --cuda-vram-limit-mib 8192 --mem 16384 -I /absolute/path/to/rootfs -- /bin/your-server
"$SMOLVM" machine exec --name inference -- nvidia-smi -L
"$SMOLVM" machine stop --name inference
"$SMOLVM" machine start --name inference
"$SMOLVM" machine exec --name inference -- nvidia-smi -L
"$SMOLVM" machine delete --name inference -f
```

The VMM owns the broker until the VM stops. A cold start runs the saved
command again with a fresh CUDA context and the original memory budget.
Keep the bundle at the same location and set `SMOLVM_CUDA_DEVICE_DIR`
when starting the machine. The CLI checks the path against the saved
read-only mount. Running `machine exec` needs no bundle setting.
After the VMM exits, stop and delete wait up to three seconds for the
detached broker to exit. A timeout keeps the broker identity for retry.
A new start also checks it before acquiring a GPU. This requires a
matching launcher and CLI. GPU memory does not survive a stop.
For cooperative pause on R620, see the smol-nvidia README. Branch and
portable checkpoints remain unsupported.

Rebuild the agent and driver bundle together for automatic CUDA JIT
caching. The guest mounts a private directory from the machine's overlay
storage at `/run/smolvm-cuda-cache` for the workload UID. The launcher
sets `CUDA_CACHE_PATH` when that directory is writable and private.
It also sets `TORCHINDUCTOR_CACHE_DIR` to the `inductor` subdirectory.
Explicit paths take precedence. The driver controls its own eviction, and
the cache consumes guest disk space. A new machine starts empty.

For direct Triton kernels, a missing or read-only home directory can
prevent the launcher from compiling. In that case the device sets
`TRITON_HOME` to the private cache and leaves `TRITON_CACHE_DIR` for
TorchInductor or the user. To reproduce, run `python triton-cache.py` as
a non-root user with HOME on a read-only mount, a C compiler, matching
Python headers and ptxas. Repeat with an explicit writable TRITON_HOME.
Both runs must print the expected home and match the CPU reference.
On an RTX 5070 Ti with Triton 3.6.0, the first and 300th warm RMSNorm
results matched nvproxy byte for byte. The warm loop averaged 16.20 µs
per call versus 12.54 µs under nvproxy with TRITON_HOME set to /tmp.

To check persistence, run `attention-cache.py` via `machine exec` twice
and once more after stop and start. Use a 10 GiB GPU budget and an image
with PyTorch. On an RTX 5070 Ti with UID 1000 and `HOME=/tmp`, the
three jobs took 11.49, 3.55 and 3.65 seconds, excluding VM lifecycle
commands. Previously the third job took 10.99 seconds because boot
cleared the default cache in `/tmp`. The new directory retained 49 MiB
of compiled code across restart. Each job allocated a new 8 GiB KV cache.

On one RTX 5070 Ti, the CLI test passed NVML monitoring, concurrent
CUDA workers with 3 GiB and 8 GiB guest RAM and a PyTorch FP32 matrix check. The
eager OPT-125M test below matched nvproxy across all 11 batches. A single
sequential comparison measured 1,967 ms for the first batch after setup
and 147 ms for the median warm batch, versus 1,734 ms and 132 ms with
nvproxy. These timings exclude startup and model loading. Keep stdout
and stderr separate when comparing token IDs. The CLI suppresses broker
traces, so use the standalone harness for the allocation release checks.

## Framework workloads

With the bridge build, use `workload` to run a trusted program in a fresh
6 GiB guest. The other probes use 1 GiB. Supply a self-contained runtime,
matching CUDA libraries and input data via read-only directories. Use a
dedicated writable output directory. The broker has a 180-second deadline.

For a larger workload VM, set `CUDA_TEST_MEMORY_MIB` and `CUDA_TEST_CPUS`
on the host. `CUDA_TEST_DEVICE_GIB` sets the broker's aggregate device
allocation budget (1–256 GiB). Guest environment variables cannot change
it. Leave room for driver overhead and confirm free VRAM before increasing
the budget. CUDA and NVML totals are capped at this budget. Available
memory is the smaller of physical free memory and unused VM budget.

### Stable Diffusion 1.5

Run `python diffusion.py MODEL OUTPUT` in each sandbox using the same
local FP16 safetensors snapshot with its safety checker. Use a new output
directory for each process. After both jobs exit successfully, run
`bash check-diffusion.sh ref.log vm.log ref-output vm-output`. It compares
five PNG files byte for byte, including a repeated prompt and seed.

On an RTX 5070 Ti with PyTorch 2.10, Diffusers 0.37.1, cuDNN 9.10.2
and driver 620.85.02 (nvproxy unsupported-driver override), each
request used 20 steps at 512 × 512. Model load includes moving weights
onto the GPU. Request timings include synchronization and safety checks,
excluding PNG encoding. Warm medians cover requests two through five.

| Run | Backend | Model load | First request | Warm median |
|---|---|---:|---:|---:|
| 1 | nvproxy | 3.28 s | 17.88 s | 855 ms |
| 1 | smolvm | 2.93 s | 18.17 s | 876 ms |
| 2 | nvproxy | 1.13 s | 15.16 s | 839 ms |
| 2 | smolvm | 2.97 s | 15.69 s | 869 ms |

Both runs matched all outputs. Each backend reused its own driver cache
across processes. The second guest run included the Triton home fallback.

### Single-GPU LoRA and checkpoint handoff

Run the following inside each sandbox with identical local Qwen2 weights,
tokenizer and a corpus of at least 2,048 tokens. Use a fresh output path
on a writable mount for each backend. Keep the adapter and optimizer
checkpoints from steps four and eight.

```bash
NCCL_SOCKET_IFNAME=lo python distributed-lora.py MODEL CORPUS OUTPUT
```

Copy both checkpoints from each backend to a new directory on the other.
Start fresh sandboxes and repeat the command with the copied directory
as OUTPUT and `--resume`. This reloads the base model, restores step four
and requires exact step-eight adapter and AdamW state. Compare the original
and restarted stdout logs and both guest broker logs on the host.

```bash
bash check-ddp.sh ref.log vm.log ref-output vm-output \
    ref-resume.log vm-resume.log vm.broker vm-resume.broker
```

On one RTX 5070 Ti with PyTorch 2.10, BF16 and a 10 GiB guest GPU budget,
the initial eight-step run took 198.91 ms per warm step in smolvm and
166.55 ms under nvproxy (median excluding the first step). Both produced
byte-identical checkpoints. After exchanging them, the first resumed step
finished at 26.57 s in smolvm and 26.67 s under nvproxy. These are single
runs timed from script start and exclude VM
startup. This exercises NCCL at world size one. It leaves multi-GPU
collectives and live CUDA snapshots untested.

### Quantized adapter training

Use the same local model and corpus with bitsandbytes 0.51.0. Run
`python qlora.py MODEL CORPUS OUTPUT --paged` in each fresh sandbox.
This trains rank-16 adapters on the down projections of a nested NF4
model with paged 8-bit AdamW. To exercise CUDA memory pools instead,
omit `--paged` and set `PYTORCH_ALLOC_CONF=backend:cudaMallocAsync`
in both environments. That workload uses rank-eight query and value
adapters. Compare each configuration only with its matching baseline.

```bash
bash check-qlora.sh --paged ref.log vm.log ref-output vm-output vm.broker
# For the memory pool run, use its own logs and outputs.
bash check-qlora.sh --async ref.log vm.log ref-output vm-output vm.broker
```

The checker compares all eight losses, both checkpoints and the exported
adapter. It requires managed-memory migrations for paged training and
pool unmaps for async allocation. Both configurations matched all training
artifacts. The async run on protocol 25 took 209.93 ms per warm step in
smolvm and 171.37 ms in nvproxy, with 3,033 MiB peak allocation on both.

On protocol 26, the single-GPU paged run used 28 paged parameter states
and recorded 448 migrations through shared memory. Warm medians in ms
on the RTX 5070 Ti, excluding step one, were

| Backend | Forward and zero grad | Backward | Clip and update | Final sync | Full step |
|---|---:|---:|---:|---:|---:|
| smolvm | 83.96 | 78.68 | 10.64 | 0.01 | 173.58 |
| nvproxy | 67.73 | 68.23 | 7.53 | 0.01 | 142.34 |

These are independent host duration medians. GPU work can overlap calls.
In a separate instrumented comparison, switching migration from socket
to shared memory reduced clip and update from 17.81 to 10.68 ms and the
whole step from 183.13 to 179.26 ms. Each configuration ran once.

### Worker recovery

Run `worker-recovery.py /path/to/minilm` with the same PyTorch environment
and model under nvproxy and the virtual device. Use an 8 GiB device budget
and 20 GiB of guest memory. For the direct broker harness, include broker
stderr in the guest log and compare with
`bash check-worker-recovery.sh nvproxy.log guest.log`. It checks the output
digest, eight worker exits and cleanup. The CLI keeps broker logs separate.
The report splits forced exits from explicit managed-memory releases.
Each row averages four phase medians and four phase maxima, and gives the
worst individual request. Exit time measures when the parent observed the
worker exit, including time spent completing an inference request.

On an RTX 5070 Ti with driver 620.85.02 and nvproxy's driver override,
both foreground VM runs matched the reference over 1,152 batches and
released 47 pins and 224 mappings. Each pressure worker held 4 GiB of
GPU memory and 1 GiB of managed memory. The table averages the median
and slowest request from each of eight 64-request exit phases in one
run per configuration. Inference still stalled during teardown even
with interleaved channel release.

| Backend | Mean median | Mean slowest request |
| --- | ---: | ---: |
| nvproxy | 3.26 ms | 3.88 ms |
| Guest, previous broker | 4.04 ms | 55.35 ms |
| Guest, interleaved release | 4.15 ms | 51.38 ms |

A later paired run compared dedicated slot removal with and without a
guard before removal. The VMM can acknowledge a guarded semaphore while
KVM retires the slot. Managed allocations still wait for removal. Both
runs matched the reference and released all 47 pins and 224 mappings.

| Dedicated slots | Mean observed exit | Mean slowest request | Worst request |
| --- | ---: | ---: | ---: |
| Wait for removal | 93.38 ms | 50.82 ms | 58.66 ms |
| Guard semaphores first | 81.25 ms | 45.84 ms | 59.99 ms |

This reduced average exit time. The worst inference still stalled.
Extending early acknowledgement to managed allocations produced 69–70 ms
stalls on the first forced exit in two runs, so that variant was discarded.

In a follow-up trace, the notification socket was readable at 234 of
280 checks between channel releases. The memory eventfd was readable
at zero of those checks. One root session took 15.3 ms to retire 16
channels while the surviving worker submitted 15 times. A MiniLM
request averaged 167 submissions across the run.

These scheduling experiments used the same reference and one instrumented
guest run per variant. Times are means across eight exit phases in ms.
The parent checks for exit between requests, so the last column includes
observation delay. The experimental variants were discarded.

| Scheduling | Median request | Slowest request | Observed exit |
| --- | ---: | ---: | ---: |
| nvproxy | 3.26 | 3.88 | 50.11 |
| Guest, one kick per release | 4.07 | 49.19 | 93.12 |
| Separate channel release thread | 4.00 | 51.87 | 89.94 |
| Service submissions during managed unmap | 4.08 | 52.96 | 96.98 |
| Up to 1.3 ms of submissions per release | 4.08 | 39.46 | 104.59 |
| Up to 0.9 ms per release plus managed unmap overlap | 4.13 | 33.74 | 116.18 |

Longer turns spread cleanup across more inference requests and delayed
worker exit. Moving channel releases to a second thread still left the
broker waiting on driver queries. Compare both latencies when changing
teardown scheduling.

#### Worker recovery across VMs

To separate broker contention from host driver contention, run two trusted
VMs on the same dedicated GPU. Give each VM its own broker, 4 vCPUs,
20 GiB RAM and an 8 GiB device limit. Mount a fresh empty host directory
read-write at `/join` in both guests. Run these commands concurrently,
one per guest, in the same Python environment as the single-VM test.

```bash
python worker-recovery.py /path/to/minilm inference /join
python worker-recovery.py /path/to/minilm pressure /join
```

The inference VM requests each exit immediately before a 64-request
phase and fails if the other VM has not confirmed exit by the end.
The pressure VM times its own wait for the worker. This excludes the
inference parent's polling delay in the single-VM measurement. Append
each broker's stderr to its own guest log, then run
`bash check-worker-recovery.sh nvproxy.log inference.log pressure.log`.
The checker verifies each broker's mapping and pin lifetimes separately.

On the same RTX 5070 Ti, the mean slowest request across eight exits
was 52.38 ms in one VM and 18.86 ms with separate VMs. The two-VM setup
also doubles the vCPU and RAM allocation. In a separate traced run,
each of eight NVIDIA control descriptor closes in the pressure VM
overlapped a 15.7–17.3 ms driver query in the inference VM. Separate
brokers still contend in the host driver.

Releasing individual RM and UVM channels with no local peer shortened
the longest traced close to 7.04 ms. Without tracing, the mean slowest
request moved from 18.86 to 17.89 ms, the worst from 20.63 to 25.47 ms,
and mean worker exit from 71.83 to 74.58 ms. With just one run per
configuration and mixed results, the broker keeps individual release
limited to sessions with a live local peer.

### Batched MiniLM inference

Run `python batched-inference.py /models/minilm` with the same local MiniLM
weights and PyTorch environment on each backend. Use a dedicated GPU with
less than 32 GiB available and a 10 GiB guest budget. Compare logs with
`bash check-batched-inference.sh nvproxy.log guest.log`.

The probe captures a graph for each batch shape, alternates two distinct
token inputs and checks exact FP16 embedding equality against eager
inference. A 32 GiB allocation must fail after round six. Four further
rounds must succeed on the same graphs. The checker compares all twelve
output hashes across backends. Use an explicit broadcast padding mask
in both modes. Without it the tested Transformers build took different
attention paths during capture and eager execution, with small numerical
differences on both backends.

Median milliseconds for eight rounds after two warmups on one RTX 5070 Ti
with PyTorch 2.10, Transformers 5.5.3, the default allocator and driver 620.85.02. The reference
used nvproxy's unsupported-driver override. Timing includes reading the
embedding back to CPU and copying tokens to the graph input for replay.
It excludes model loading, tokenization and graph capture.

| Batch × tokens | smolvm eager | nvproxy eager | smolvm graph | nvproxy graph |
| --- | ---: | ---: | ---: | ---: |
| 1 × 32 | 3.420 | 2.677 | 0.308 | 0.284 |
| 16 × 128 | 3.357 | 2.601 | 0.959 | 0.938 |
| 128 × 512 | 35.788 | 35.791 | 35.844 | 36.036 |
| 4 × 32 | 3.878 | 2.887 | 0.397 | 0.374 |
| 32 × 384 | 6.236 | 6.131 | 5.977 | 5.956 |
| 8 × 256 | 3.277 | 2.617 | 1.097 | 1.056 |

Counting shared submissions toward eventfd registration reduced 1 × 32
eager time from 4.845 to 3.420 ms and 4 × 32 from 5.374 to 3.878 ms
in successive runs on this host. The smaller eager batches still take
longer than on nvproxy.

Repeating with `PYTORCH_ALLOC_CONF=backend:cudaMallocAsync` produced the
same embeddings on both backends. Output buffers are allocated before
capture to avoid freeing graph-owned outputs outside capture.

### MiniLM with CPU offload

Run `python offload-inference.py /models/minilm` on each backend with
Accelerate installed. Compare the logs with
`bash check-batched-inference.sh --offload nvproxy.log guest.log`.
Each batch alternates two inputs. The test compares every hidden state
to the resident model and checks that Accelerate releases the parameters
after every forward pass. The checker compares all six output hashes.

On an RTX 5070 Ti with driver 620.85.02, PyTorch 2.10, Accelerate 1.16
and nvproxy's unsupported-driver override, both processes reduced live
PyTorch allocations from 55,793,152 to 9,806,848 bytes. The allocator
may retain reserved blocks. The guest had an 8 GiB GPU budget.
Medians in milliseconds include copying the entire hidden state to CPU.
Each measurement covers eight requests after two warmups.

| Batch × tokens | smolvm resident | nvproxy resident | smolvm offloaded | nvproxy offloaded |
| --- | ---: | ---: | ---: | ---: |
| 1 × 32 | 3.022 | 2.482 | 24.029 | 17.128 |
| 16 × 128 | 3.749 | 2.685 | 23.927 | 21.125 |
| 32 × 384 | 6.332 | 5.961 | 28.002 | 29.152 |

### Streaming inference and idle memory

Run `python3 streaming-chat.py /models/Qwen2.5-1.5B-Instruct --sleep` on
each backend separately with vLLM 0.17.1, a 12 GiB device budget and
20 GiB of guest RAM. Use a dedicated GPU with at least 12 GiB free.
Keep the test on isolated loopback. The sleep option enables vLLM's
development endpoints. It offloads weights to host RAM and drops the KV
cache while the server remains alive. A live CUDA context still uses VRAM.

For a workload exceeding 12 GiB of live GPU memory, use a dedicated
16 GiB card, set the guest budget to 16384 MiB and pass `--kv-cache-gib 10`
to both runs. Add `-v cache_gib=10` to both `check-idle.awk` invocations.
Each cycle must release at least 10 GiB and exceed 12 GiB after wake.

One 10 GiB cache run per backend on the RTX 5070 Ti with Qwen2.5-1.5B,
vLLM 0.17.1 and the nvproxy unsupported-driver override for 620.85.02
matched all eight chat turns and the three 32-token streaming rounds.
Both used 13,900 MiB awake and 530 MiB asleep across all three cycles.
Times start inside the workload and exclude VM boot.

| Operation | nvproxy | smolvm |
| --- | ---: | ---: |
| Server ready | 109.87 s | 77.63 s |
| First sleep | 1,341 ms | 2,011 ms |
| Later sleeps | 332–380 ms | 342–346 ms |
| Wake | 366–386 ms | 321–322 ms |

Use the same response length for both backends. The default is 32 tokens.
Add `--tokens 128` for longer responses. Each of the eight streams must
report the expected completion count and match its serial response.
Batch throughput divides the sum of these counts by wall time from the
earliest request start to the last stream completion. This includes
queueing and time to first content. It excludes sleep, wake, the
separate cancelled request and post-batch health checks.

After the timed rounds the probe sends the eight prompts again, first
serially and then concurrently, with normal end-of-sequence handling.
Each stream must finish with `stop` within 256 tokens. The checker compares
the token counts and SHA-256 digests of the complete UTF-8 responses.
These extra requests are excluded from throughput. A mismatch in the
forced-length rounds still fails the run.

On the same RTX 5070 Ti and model, the eight ordinary completions
stopped at 102–105 tokens. All eight texts and token counts matched
between serial and concurrent execution and across both backends.
The answer that differed under forced generation stopped at 105 tokens.
Its 431 characters were identical in both forced variants, which
diverged only at character 507.

Capture the workload output and include the broker's stderr in the guest
log or pass the separate broker trace as the last argument to `check-chat.sh`.
Record host samples for each run with the command below. Stop the
sampler after that workload exits. The guest clock must be synchronized
with the host. Run the checker in the sampler's time zone.

```bash
nvidia-smi --query-compute-apps=timestamp,pid,used_memory --format=csv,noheader,nounits -lms 150 >guest.csv
```

Repeat for `nvproxy.csv`. Check all three cycles, including concurrent
requests after wake and recovery from a streaming client disconnect.

```bash
bash check-chat.sh --sleep nvproxy.log guest.log
awk -f check-idle.awk guest.log guest.csv
awk -f check-idle.awk nvproxy.log nvproxy.csv
```

The summary reports time to server readiness inside the workload, time
to first content on the first serial request, the slowest concurrent
batch and aggregate tokens/s. The rate divides all three batches' tokens
by their combined wall time. It excludes the gaps between batches.

One sequential pair on the RTX 5070 Ti (620.85.02, nvproxy driver
override) used Qwen2.5-1.5B-Instruct, vLLM 0.17.1, a 7 GiB KV cache
and eight streams of 32 tokens per batch. The release CLI used the
supervised broker and the pinned Linux 6.18.67 guest kernel.

| Runtime | Ready | First content | First request complete | Slowest batch | Tokens/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| nvproxy | 74.06 s | 944 ms | 1,316 ms | 620 ms | 696 |
| smolvm | 77.90 s | 1,172 ms | 1,314 ms | 586 ms | 796 |

All eight natural responses matched. Both released 10,290 MiB per sleep
and recovered from a disconnect. Most of the throughput difference came
from the third batch (296 vs 197 ms). This single pair cannot establish
a consistent lead.

With `--sleep --tokens 128`, one nvproxy run and one completed guest run
on the RTX 5070 Ti produced these aggregate completion rates. Each round
starts after a wake. The reference used the unsupported-driver override
with NVIDIA 620.85.02. The guest had four vCPUs. Host scheduling and
request batching were uncontrolled.

| Round | nvproxy tokens/s | Guest tokens/s |
| --- | ---: | ---: |
| First wake | 895 | 945 |
| After disconnect | 1,638 | 1,650 |
| Third wake | 1,402 | 1,540 |

The first guest attempt failed exact equality. One concurrent response
changed from “assistant” to “user” near the end of the forced 128-token
completion. All serial responses matched nvproxy. An unchanged guest
rerun passed all rounds. The cause remains unresolved. The rates above
describe completed runs only. Enabling `VLLM_BATCH_INVARIANT=1` on this
vLLM 0.17.1 build failed on both backends during Triton compilation.
A kernel required 106,496 bytes of shared memory per block and this
GPU allows 101,376.

The memory check compares the highest idle and lowest awake samples for
the same process. It requires a drop of at least the configured 7 GiB KV
cache size. The two-second measurement windows are excluded from timings.

On an RTX 5070 Ti, Qwen2.5-1.5B-Instruct released 10,290 MiB on each
cycle and retained 530 MiB on both backends. The first sleep required 84
pin leases. With a 20 GiB VM, advising host huge pages took 18.0 and
20.7 seconds on first sleep. The host recorded 355 additional compaction
stalls during the 18-second sleep. Skipping the hint took 3.0 seconds,
versus 1.3 seconds under nvproxy. Later sleeps took 332–333 ms in the
guest and 313–348 ms under nvproxy. These are individual runs on a
shared-memory host with THP defragmentation set to `madvise`.

The test VMM skips the host hint once a GPU VM reaches a 4 GiB
pin budget at 20 GiB of RAM. This trades some fresh pin speed for lower
stall risk. In a separate probe allocating the same buffer sizes without
loading the model, pin time increased from 0.75–0.77 s to 2.59–2.62 s.
The guest page policy is unchanged.

To exercise application-owned registrations, set this variable on both
backends before launching the same sleep test.

```bash
export PYTORCH_ALLOC_CONF=pinned_use_cuda_host_register:True,pinned_num_register_threads:4
```

On the same RTX 5070 Ti, this configuration used 118 simultaneous pin
leases in the guest. One unaligned 512 MiB buffer spanned 131,073 pages.
The offload test in `check-offload.sh` covers this boundary, 144 concurrent
small registrations, readback beyond 2 GiB, quota exhaustion and reuse.

| vLLM level-1 sleep test | nvproxy | KVM guest |
| --- | ---: | ---: |
| First sleep, default allocator | 1,286 ms | 2,972 ms |
| First sleep, four registration threads | 1,157 ms | 1,771 ms |
| Later sleeps, four registration threads | 325–328 ms | 310–318 ms |
| Wake, four registration threads | 332–366 ms | 312–315 ms |

One run per configuration. The default run preceded the pin limit changes.
Both configurations matched the streaming responses and released at least
10,290 MiB per cycle. The lab used runsc's unsupported-driver override
with NVIDIA 620.85.02. These timings cover vLLM requests within a running
server. They exclude VM startup and model loading.

### Reloading discarded model weights

Run `VLLM_ENABLE_V1_MULTIPROCESSING=0 python reload-inference.py /models/Qwen2.5-1.5B-Instruct`
on each backend with the same local weights and vLLM 0.17.1. Capture stdout
and stderr separately. With vLLM info logging enabled, compare the stdout
logs and the foreground VM broker's stderr using
`bash check-reload.sh nvproxy.log guest.log broker.log`.

This uses eager execution, Triton attention, a 4 GiB KV cache and no prefix
caching. Level 2 discards the weights. Each wake restores the weight
allocations, reloads the model from files and then restores the KV cache.
Each backend regenerated the same 32 tokens for each of four prompts after
all three cycles. vLLM reported 7.53–7.61 GiB freed per sleep, with no
allocator backup in CPU memory.

| Median of three cycles | nvproxy | smolvm |
| --- | ---: | ---: |
| Sleep | 31.27 ms | 30.66 ms |
| Wake weights and reload from files | 1,281.91 ms | 1,633.83 ms |
| Wake KV cache | 3.95 ms | 2.33 ms |

One run per backend on the RTX 5070 Ti, NVIDIA 620.85.02 with the
nvproxy unsupported-driver override. The guest used 4 vCPUs, 20 GiB
RAM and a 12 GiB GPU budget. The VM read a mounted host directory.
These are application timings including file access and exclude initial
model load and generation.

As a separate check, copying the same 2.9 GiB model directory to guest
tmpfs under `/dev/shm` before constructing the engine took 3.36 s.
Median reload fell to 1,326.93 ms. All outputs matched. This isolates
the effect of model file placement within the VM. Staging consumes
additional RAM and the three reloads alone did not repay the copy time.

### Parallel preparation of pinned memory

On the same GPU with four vCPUs and 20 GiB guest RAM, vLLM 0.17.1
served Qwen2.5-1.5B-Instruct with the default allocator. Each column
is one run with three level-1 sleep cycles. The nvproxy comparison
used the unsupported-driver override for 620.85.02.

| Request | nvproxy | Guest before | Guest after |
| --- | ---: | ---: | ---: |
| First sleep | 1,335 ms | 2,959 ms | 1,984 ms |
| Later sleeps | 380–383 ms | 337–339 ms | 337–339 ms |
| Wake | 387–394 ms | 320–322 ms | 322–323 ms |

All three runs matched eight natural chat turns and three fixed-length
rounds. Each released 10,290 MiB per sleep. The server stays alive and
retains 530 MiB of GPU memory. This measures application offload within
a running VM. Live device snapshots remain unsupported.

For a writable shared anonymous buffer of at least 32 MiB within the
estimated per-buffer limit, up to three guest kernel workers fault in
later pages while the caller pins the buffer. Each worker rechecks the
mapping and cancellation flag between chunks of up to 64 MiB.
This uses extra guest CPU during cold allocation. Only one buffer per
VM gets helpers at a time. The caller still pins every page and joins
all helpers before returning, including on failure.

Run `bash check-offload.sh` to replay the 76 allocations (3,762 MiB)
without model loading. Set `REFERENCE_RUNNER` to include nvproxy.
The timer covers allocation only. The probe then copies unique tags
through the GPU and checks every 4 KiB page after all transfers.
In a paired run the guest allocated the buffers in 1.59 s and nvproxy
in 1.02 s. Both verified 963,072 page tags.
The separate quota probe targets worker termination during a second
2 GiB allocation. Scheduling determines the exact interruption point.

### Large host registrations

Run `python pinned-model.py /path/to/model.safetensors` in a fresh process
on both backends. Use four CPU threads and 24 GiB guest RAM for the
Qwen2.5-1.5B checkpoint below. The probe reads the file as bytes.
It times PyTorch's default pinned allocation and CPU copy separately
from the synchronized GPU transfers. Each download must reproduce the
entire file after clearing the pinned destination.

With PyTorch 2.10 on an RTX 5070 Ti (620.85.02, nvproxy unsupported-driver
override), the median first pinned copy of the 3,087,467,144-byte file
took 3.026 s with the old 512 MiB helper cutoff, 1.437 s with chunked
helpers and 1.397 s under nvproxy. Three fresh processes per configuration
each completed two verified round trips. PyTorch allocated a 4 GiB buffer
in each guest. These times exclude disk reads and model deserialization.

On the same GPU, a single application-owned buffer held the entire
3,087,467,144-byte Qwen2.5-1.5B-Instruct safetensors file. Clone the
memory-mapped bytes into ordinary CPU RAM, allocate an equally sized GPU
tensor and synchronize before timing `cudaHostRegister`. Upload the bytes,
clear the host buffer, download into it and compare with the original file.
Synchronize after each transfer. Both round trips matched every byte.

| Operation | nvproxy | KVM guest |
| --- | ---: | ---: |
| Register populated host buffer | 328 ms | 369 ms |
| Upload | 255–257 ms | 258 ms |
| Download | 239–240 ms | 244–245 ms |

These are two transfers per direction after one registration per backend.
They exclude file reads, CPU allocation, deserialization and model startup.
The measurement uses explicit registration.

PyTorch's `pin_memory()` rounded the same file to 4 GiB. The default
allocator used 1,048,576 pages and four-thread registration used
1,048,577 because of alignment. A 20 GiB VM cannot fit either alongside
driver buffers. Both passed in a 24 GiB VM. The following timings include
allocation and the CPU copy in the first two rows. The last two rows
cover two transfers per direction with the default allocator.

| Operation | nvproxy | KVM guest |
| --- | ---: | ---: |
| First pin, default | 1.54 s | 4.71 s |
| First pin, four registration threads | 1.18 s | 3.28 s |
| Upload | 254–256 ms | 254 ms |
| Download | 243–244 ms | 246–250 ms |

Run `check-offload.sh` with room for a 24 GiB VM. It checks an unaligned
4 GiB registration, rejects another 1 GiB while the first buffer is live,
checks the last bytes and retries after freeing the larger allocation.

In a 40 GiB VM, registering two concatenated copies of the same file as
one 6,174,934,288-byte buffer took 725 ms versus 602 ms under nvproxy.
Both copies matched after two round trips. Uploads took 518–521 ms in the
guest and 518–520 ms under nvproxy. Downloads took 481–482 ms and
490–493 ms respectively. This probe used explicit registration.

### Reusing GPU memory between VMs

Run the sleep test with `--sleep --handoff-dir /flags`. Mount a fresh,
private host directory at `/flags` with write access for the server user.
Start the host helper alongside the server and sample GPU processes as
above. Supply a launcher that starts a fresh VM on the same GPU, runs
`attention-cache.py` with PyTorch, forwards stdout and waits for VM exit.

```bash
bash run-handoff.sh "$flags" "$launcher"
awk -v handoff=1 -f check-idle.awk guest.log guest.csv
```

Each sleep gives a different process time to fill an 8 GiB BF16 cache
and check attention across four layers. The checker requires simultaneous
samples of that process using at least 8 GiB and the original server
using at most 1 GiB for at least half a second. Run the chat comparison
above to verify responses after wake. The host coordinates each handoff
explicitly. The original server keeps running and rebuilds its KV cache.

### Cold and warm CUDA compilation

Time the standalone `attention-cache.py` runner from launch to exit.
Keep the image seed cache across fresh VMs to compare with a prepared
nvproxy rootfs. A new `XDG_CACHE_HOME` per launch can add a separate
image builder VM. Keep machine state separate.

For a warm run, create a private directory with `mktemp -d` once per
trusted workload and backend. Give its guest user write access. Add
`-v "$cache:/jit" -e CUDA_CACHE_PATH=/jit` to the smolvm run and the
equivalent writable bind and environment variable to the nvproxy OCI
config. Run once to populate each cache. Never share writable compiled
code across tenants. Remove the directories after testing.

On one RTX 5070 Ti, with a prepared image, 4 vCPUs for smolvm and a
debug CLI, the standalone job took the following wall times. Both
include a one-second sampling hold and process teardown.

| CUDA cache | smolvm | nvproxy |
| --- | ---: | ---: |
| Empty (three launches each) | 11.64–11.77 s | 10.82–10.86 s |
| Populated (three guest and two reference launches) | 4.36–4.50 s | 3.31–3.32 s |

The `attention_ms` line separates PyTorch import, explicit CUDA
initialization, cache fill and the four attention checks. The last
phase includes GPU result validation. It fell from 7.3 s to 0.28 s
in the guest with about 50 MiB of cached code. These timings measure
a short process including first-use compilation and verification.
They cannot predict steady-state attention throughput.

### Stock CUDA toolkit

On a dedicated Linux x86-64 host with one GPU, build the
[device CLI and runtime](#reproduce). Install `jq`, `xxd`, the CUDA toolkit,
NVML headers and gVisor's `runsc`. From the repository root run

```bash
CUDA_TEST_MANY_IPC=1 bash tests/cuda-device/check-toolkit.sh --runsc /absolute/path/to/runsc
```

Use a trusted checkout and runtime. The explicit `--runsc` option uses
`sudo -n` for gVisor and its temporary state under `/run`. Run the script
as a regular user. It shares the same read-only probe binaries, driver
libraries and toolkit with both sandboxes. The smolvm broker stays on
the host. Only the nvproxy reference receives NVIDIA device nodes.
Choose a driver supported by your runsc build. The lab used
`NVPROXY_ALLOW_UNSUPPORTED_DRIVER=1` to opt into gVisor's latest ABI
for 620.85.02. This override is off by default.

Set `CUDA_HOME` to the host toolkit (default `/opt/cuda`).
`CUDA_GUEST_LIB` defaults to its `lib64` directory. For an external
nvproxy harness, omit `--runsc` and set [`REFERENCE_RUNNER`](#current-result).
The harness must supply matching runtime libraries. The four final
allocation and accounting tests exercise smolvm's own limits.

#### H100 SXM, CUDA 12.8

Median microseconds across five successful runs on one shared H100 with
driver 570.148.08. The guest ran under nested KVM with two vCPUs, 2 GiB
RAM and a 2 GiB GPU budget. The CLI was a debug build with a release VMM.
The reference needed `NVPROXY_ALLOW_UNSUPPORTED_DRIVER=1` and
`NVPROXY_DRIVER_VERSION=570.133.20` because runsc lacked the exact ABI.

| Operation | Native | nvproxy | smolvm |
| --- | ---: | ---: | ---: |
| One increment kernel, 2,000 launches | 2.496 | 2.520 | 11.146 |
| One 16-kernel graph, 500 replays | 18.851 | 18.847 | 18.945 |
| One 1024×1024 FP16 cuBLAS multiply, 100 repeats | 7.355 | 7.418 | 25.300 |

The first two rows use elapsed time through final synchronization.
The matrix test uses CUDA events and checks every output against a CPU
formula. Four of 17 guest starts failed in KVM_RUN with ENOMEM before the
agent came up, including retries of failed probes in the total. Startup
is excluded from the timings.

A failed launch trace showed both vCPUs exiting before guest entry.
The launcher had selected the KVM workarounds using retired CUDA flags,
so neither the delay nor retries were enabled by the CLI. The earlier
32/32 run used an explicit delay override. With the broker assignment
selecting both workarounds, the first KVM entry occurred over 5 ms after
vCPU thread setup and 50 consecutive fresh discovery launches passed
without overrides. A subsequent baseline run on the same nested host
exhausted the bounded retry window before boot. A fresh launch passed.
This failure remains intermittent.

The patched Linux VMM now starts paused vCPUs with a channel message
alone. A redundant signal could interrupt KVM during its first entry.
Subsequent pause and resume operations retain their normal signals.
On the H100 host, 20 baseline boots and 30 patched boots succeeded.
Ten additional traced boots with the teardown fix showed no startup
kicks or aborts. These runs cannot rule out other causes of ENOMEM.

GPU discovery and the cuRAND, cuSPARSE and cuSOLVER probes passed.
With ECC status enabled, 142 of 143 device attributes matched nvproxy
on this host. Only multicast differed. The ECC check compares the driver
mode and runs real kernels. No physical memory error was injected.

A follow-up on the same H100 used the optimized CLI and the same nvproxy
driver override. Times in microseconds, lower is better. The first two
rows are medians of five interleaved `check-compute.sh` rounds. The rest
are one run of `toolkit/square.cu` and `toolkit/gemm.cu` per backend.

| Operation | smolvm | nvproxy |
| --- | ---: | ---: |
| Affine kernel with a sync after each launch | 32.31 | 9.88 |
| Affine kernel, batch of 100 including final sync, per launch | 11.76 | 2.65 |
| One increment kernel, 2,000 launches | 12.38 | 2.49 |
| One 16-kernel graph replay | 19.03 | 18.89 |
| One 1024×1024 FP16 cuBLAS multiply | 27.35 | 7.58 |

Reading hardware error status adds work at synchronization. A single
pre-ECC baseline measured 16.76 µs per synchronized affine launch and
11.31 µs per batched launch. These figures come from one shared host.

For a training check, run `python3 attention-training.py` in both
sandboxes with PyTorch 2.7.0+cu128 and NumPy. Use two CPU threads,
4 GiB of VM RAM and a 2 GiB guest GPU budget. The same H100 and driver
override were used here. Both backends selected FlashAttention. The
probe compares FP16 causal attention and gradients with FP32 CPU results
and prints hashes of the CUDA tensors converted to FP32. Deterministic
mode gave identical hashes across three fresh processes per backend.
Default backward runs varied even between two nvproxy processes.

| Tokens | nvproxy | smolvm |
| --- | ---: | ---: |
| 512 | 36.87 µs | 62.50 µs |
| 2,048 | 69.82 µs | 69.56 µs |

These are median forward times across the three runs, each using five
warm batches of 100 calls with batch size two, eight heads and head
dimension 64. They exclude setup, transfers and backpropagation.

The activity probe links the toolkit’s static CUPTI library and starts
profiling after CUDA initialization. In each of two cycles it checks all
ten affine kernel records against the CPU trace interval and verifies
the resulting buffer. The guest translates CPU timestamps using the
midpoint of the timer request. This assumes an unscaled TSC and leaves
uncertainty from asymmetric request latency. GPU timestamps are unchanged.
This covers activity tracing only. Hardware performance counters remain
out of scope.

#### Compiled training

Use the same PyTorch build, C toolchain and physical GPU on each backend.
Run `compiled-training.py` in a fresh process with a private writable cache.
Keep separate directories for each backend. Compiler caches contain
executable code, so never share them across trust boundaries. Check each
process exit status before comparing its output.

```bash
bash check-compiled-training.sh nvproxy.log guest.log
```

The probe compiles a two-layer GELU network with TorchInductor, computes
gradients and applies fused AdamW updates. It synchronizes before timing
and at each interval boundary. The first step includes compilation and
optimizer setup. Subsequent timings are per step. The checker compares
all six printed losses through step 411 and rejects incomplete runs.
The timings exclude process startup, imports and VM lifecycle operations.

With PyTorch 2.10.0+cu128 on one RTX 5070 Ti, the first step took
11.36 s in a fresh VM with either launcher. After stop and start, the
driver cache alone gave 4.84 s. Retaining TorchInductor artifacts as
well gave 3.09 s. Each run started training from the same seed.
A separate nvproxy process with populated compiler and driver caches
took 2.17 s using the unsupported-driver override. All six losses
matched. These are single runs. Rebuild the device bundle to enable
the new default. Cache files consume space until removed.

#### PyTorch profiling and cache state

On one RTX 5070 Ti with driver 620.85.02, PyTorch 2.10.0+cu128 captured
120 of 120 kernels per run in both environments. The runsc 20261229.0
reference used the unsupported-driver override. These are single runs
per condition. The first-cycle timings varied across runs.

| Time in milliseconds | nvproxy | KVM guest |
|---|---:|---:|
| First cycle, empty JIT cache | 1,633 | 1,647 |
| First cycle, populated JIT cache | 761 | 922 |
| TorchInductor import within that populated first cycle | 712 | 849 |
| Median of next 11 cycles, populated cache | 3.88 | 3.87 |

Use a separate empty writable directory for each backend’s
`CUDA_CACHE_PATH`. Run each workload again in a fresh process with its
own populated directory. Both directories reached 95 MiB here. Reusing a
reference cache while launching a new guest with an empty cache charges
only the guest for compilation.

Before timing, create a 2048 × 2048 FP16 tensor of ones on CUDA, multiply
it by itself and synchronize. Include the first import of
`torch._inductor.config` in cycle one. Each cycle opens a CPU and CUDA
profiler with shape and memory recording, runs five matrix multiplies
each followed by SiLU, synchronizes and closes the profiler. Check for
ten positive-duration GPU events and output values of 2048 outside the
timer. Times include instrumentation and exclude VM launch, initial
PyTorch import and CUDA initialization.

#### Pinned memory

The `mapped` probe runs a CUDA kernel on mapped host memory and checks
every word on the CPU. It exercises portable, write-combined and unaligned
registered buffers in a second context and again after that context exits.
It also registers 1,152 disjoint 4 KiB buffers and checks a GPU write to each.
With protocol 23, nvproxy passed while the guest ran out of slots at
registration 189 despite having pinned less than 1 MiB of user data.

Protocol 27 increases the shared descriptor count from 1,024 to 4,096.
Rebuild the kernel, broker, CLI and VMM together because the system
buffer indices and pin lease layout changed. On the RTX 5070 Ti the
guest registered 4,092 buffers alongside four driver buffers. The
guest-only capacity check requires an out-of-memory result, replaces
the last registration, verifies every buffer and checks broker cleanup.
The 1 GiB VM quota test registers 1,536 disjoint buffers and frees the
first 512. The remaining 64 MiB plus driver pages prevent a second
64 MiB allocation until more registrations are released.

Run `python registered-weights.py 1152` to stream 288 MiB of FP16 weights
through one reusable GPU staging buffer. Protocol 26 stopped at 1,019
tensors alongside five driver buffers. Protocol 27 and nvproxy verified
all matrix-vector products on six passes. With PyTorch 2.10, driver
620.85.02 and the nvproxy unsupported-driver override, one process per
backend gave these times. Each warm median excludes the first pass.

| Workload | smolvm | nvproxy |
|---|---:|---:|
| Register 1,152 tensors | 379 ms | 208 ms |
| Warm pass over 1,152 tensors | 37.0 ms | 38.4 ms |
| Register 512 tensors | 176 ms | 103 ms |
| Warm pass over 512 tensors | 16.3 ms | 16.9 ms |

Protocol 28 comparison on an RTX 5070 Ti with the same software and
driver override. Three fresh processes per configuration, rotating order.
The socket control used the same build with compact pin requests disabled.
Each cell is the median across processes for 1,152 tensors.

| Operation | Socket control | Shared lane | nvproxy |
|---|---:|---:|---:|
| Register | 397.4 ms | 293.6 ms | 240.6 ms |
| Warm pass | 37.5 ms | 36.7 ms | 38.2 ms |

The guest recorded 1,150–1,151 successful lane registrations per run.
All runs verified every result. Each VM released 1,157 pins and 24 mappings.
Registration is a one-time cost in this workload.

A separate PyTorch offload check registered 512 disjoint 256 KiB FP16
weight tensors with `cudaHostRegister`. Each round copied the weights
asynchronously, multiplied each 256 × 512 matrix by a vector of ones
and checked every result on the CPU. Protocol 23 failed at tensor 189.
With protocol 24 the guest and nvproxy completed four rounds. PyTorch's
default pinned allocator pooled the same workload and ran on both guest
versions.

With fresh private CUDA caches, the first round took 14.55 s in the
guest and 14.48 s in nvproxy. Each wrote 89,704,048 cache bytes. Later
rounds took 50.4–50.8 ms in the guest and 23.0–23.9 ms in nvproxy.
These are single-process measurements on an RTX 5070 Ti with driver
620.85.02 and the unsupported-driver override for nvproxy.


The pinned-memory probe allocates host buffers with the CUDA driver, then
repeats the transfers using application-owned pages registered with CUDA.
It verifies every word after asynchronous uploads and downloads at 64, 65,
128, 256 and 96 MiB. Separate quota checks use 1 GiB and 6 GiB guests to
exercise oversized requests, aggregate exhaustion and retry after free.

The regular probe also registers 2 MiB at offsets 1, 16 and 4,095 from
a page boundary. It checks the round trip and every byte in both margins.
The NVIDIA driver can map the two edge pages separately from the middle.
The guest and broker validate each page range against the same live pin,
which counts once against the VM budget. The broker requires a matching
reservation for each range. Rebuild the kernel and broker together.

On devices advertising read-only host registration, the probe registers
aligned and one-byte-offset views of a read-only file mapping. It copies
each view through its CUDA device pointer, unregisters it, and verifies
every byte through a newly registered writable buffer. Both nvproxy and
the protocol 17 guest passed on the RTX 5070 Ti with driver 620.85.02
and the nvproxy unsupported-driver override. Rebuild the VMM as well for
the new pin options.

On an RTX 5070 Ti, the old device failed PyTorch 2.10 DataLoader pinning
with `PYTORCH_ALLOC_CONF=pinned_use_cuda_host_register:True`. With this
change, two persistent CPU workers using either fork or spawn delivered
three epochs of eight batches of eight Penn-Fudan RGB images resized to
224 × 224. Both images and indices used pinned buffers and nonblocking
GPU transfers. All 64 per-image pixel sums plus indices matched nvproxy
on each epoch. With spawn, the two warm epochs took 226–227 ms in the VM
and 268–274 ms in nvproxy. This includes image decoding and scheduling
on a small repeated dataset. It does not measure model training speed.

The test VMM requests 64 KiB transparent huge pages on the bundled Linux
6.18 guest when the bridge is present and boot RAM is at least 4 GiB.
CUDA uses shared anonymous memory for its own buffers. Applications can
also register private memory. Larger physical runs let the VMM map more
pages per syscall. Two traces of the full probe counted 125,470 and 199
shared fixed mappings respectively before and after tuning. The kernel
can still fall back to base pages. The quota probe checks page ordering
with huge pages disabled on a deliberately fragmented buffer.

This guest-wide policy can increase memory use for sparse allocations.
The 4 GiB cutoff keeps it off small test VMs. It does not change host
page policy or the pin budget.

On one RTX 5070 Ti, medians of three 256 MiB runs per configuration were
as follows, in milliseconds. Pinning excludes application allocation for
the registration rows. Transfer times include stream synchronization.

| Backend | Buffer | Pin | Upload | Download |
| --- | --- | ---: | ---: | ---: |
| nvproxy | Driver allocation | 77.61 | 22.47 | 21.56 |
| Guest before | Driver allocation | 122.57 | 38.68 | 37.14 |
| Guest tuned | Driver allocation | 44.87 | 38.74 | 37.11 |
| nvproxy | Application registration | 68.83 | 22.06 | 21.52 |
| Guest before | Application registration | 88.06 | 38.80 | 37.18 |
| Guest tuned | Application registration | 39.49 | 38.69 | 37.08 |

These measurements predate the CUDA performance hint below.
The tuned runs followed the baseline series. A subsequent toolkit run
measured 20–22 ms per guest transfer. Transfer speed varied across runs,
so these results support a setup improvement only. Reusing pinned buffers
avoids repeating the registration cost.

### GPU-assisted JPEG decode

Run `bash check-jpeg.sh` with the toolkit environment and static nvJPEG
libraries. It encodes 64 distinct generated 512×512 RGB patterns at quality
90 with 4:2:0 sampling. The GPU hybrid decoder reads compressed images
from host or device memory. Each timed interval ends with a stream sync.
Outside the timer, the test checks each image's mean absolute error and
compares a checksum of all decoded pixels against nvproxy. For a burst
only the final output is checked.

RTX 5070 Ti, driver 620.85.02 with runsc's unsupported-driver override,
four guest vCPUs. Median wall time per 64 images across three paired
runs with five measurements per run, excluding the first decode.

| Input | Batches per interval | nvproxy | Guest before | Guest after |
| --- | ---: | ---: | ---: | ---: |
| Host | 1 | 5.661 ms | 7.336 ms | 5.690 ms |
| Device | 1 | 5.255 ms | 6.679 ms | 5.478 ms |
| Host | 32 | 5.296 ms | 5.485 ms | 5.428 ms |
| Device | 32 | 5.190 ms | 5.382 ms | 5.318 ms |

The nvproxy column comes from the rerun with the updated guest. In a
separate instrumented run, withdrawing an eventfd registration took up
to 1.43 ms. Previously the broker could register at the end of a short
burst and immediately have to unregister on a channel switch. Waiting
for 96 submissions kept all three JPEG runs on the shared counter and
mailbox. Short streams can spend longer on the synchronous path.
In two MiniLM runs per build with the order reversed, the mean of
the per-run eager medians changed from 3.345 to 3.348 ms for 1 × 32
and 35.748 to 35.818 ms for 128 × 512. Graph replay for 1 × 32 went
from 0.307 to 0.320 ms. Two runs cannot establish a regression bound.

The isolated batches include gaps between submissions for readback and
CPU verification. The bursts reuse the same compressed inputs and output
buffers. These timings exclude file I/O and model execution.

### Transfers after idle

The Linux 620 driver requests a per-client performance boost when starting
CUDA and clears it at teardown. The guest accepts those two exact parameter
pairs. The broker constructs the host request for that client's subdevice,
requiring a live address space and reservation to enable it. No host clock
settings are written. Keeping a CUDA context alive can increase idle power.

Run `bash check-transfers.sh` with the same environment as the toolkit
suite on an otherwise idle host. The script waits for a 2.5 GT/s link
before each backend (set `IDLE_GT` to the idle speed for your card).
It samples the negotiated link speed on the host and verifies each of
32 asynchronous 256 MiB round trips. The first 16 use a CUDA allocation,
the last 16 use a registered application buffer. Each timing includes
stream synchronization and excludes allocation and data verification.

On an RTX 5070 Ti, three idle guest starts without the hint took
38.9–75.6 ms for the first upload. The link was still at 2.5 or 5 GT/s.
With the hint, all three reached 8 GT/s before uploading and took
22.1–22.5 ms. One idle nvproxy start took 21.7 ms. Mean uploads over
the last 16 transfers were already about 22 ms before the change.

Up to 512 managed mappings can use slots from the shared KVM pool.
After the last reference closes, the VMM unregisters the slot and
unmaps the host allocation before the broker can reuse the slot.
Queue, semaphore and managed mappings share a 63 GiB guest physical
address range between 65 and 128 GiB. Queue and semaphore mappings always
consume fresh addresses. For managed memory the VMM remembers the last
1,024 revoked ranges. It can restore an address only for the exact same
virtual address, length and UVM registration. The broker assigns a new
generation on each successful registration. The guest cannot request a
generation or physical address. No backing memory or descriptor is cached.
New ranges and cache misses still consume fresh addresses, so sufficiently
varied workloads can exhaust the range. Rebuild the VMM and broker to
enable scoped reuse. The VMM maps the UVM descriptor at the same
virtual address as the guest with `MAP_FIXED_NOREPLACE`. NVIDIA's driver
handles CPU and GPU page migration. The broker bounds live managed
memory to 512 MiB across the VM by default. With at least 8 GiB each of
guest RAM and configured device memory, up to 1 GiB can be managed. Each
byte above 512 MiB reduces the budget for ordinary device allocations.
A session can advise or prefetch only
within its own mappings. This does not enable arbitrary pageable memory.
Rebuild the guest kernel, VMM and broker together.

Protocol 26 routes 58-byte UVM migration requests through the same
shared memory lanes as CUDA allocations. Shorter range operations use
the socket. Both transports check the same live UVM binding, address
range, destination UUID, flags and completion semaphore. A busy lane
can fall back to the socket only before posting the request.

On one RTX 5070 Ti, `managed_prefetch.c` issued 168 prefetches for
resident 560 KiB buffers in 586 µs with lanes, 8,203 µs with just
migrations forced onto the socket and 896 µs with nvproxy. Each number
is the median of 24 warm rounds across three processes. The test
synchronizes after each round and checks every word at the end.
These timings measure request submission, excluding synchronization
and initial allocation. They do not measure bulk data transfer.

The workload launcher selects randomized bottom-up mmap in the guest
before exec. With both sides allocating top-down, CUDA could choose an
address already used by the VMM. In a disposable VMM with the upper
address range occupied, the first 4 MiB mapping failed with `EEXIST`.
With the guest layout change, the reuse probe and paged QLoRA passed
under the same conditions. Explicit address requests can still collide.
The VMM refuses to replace live mappings and reports the error to the
broker. The probe checks that managed buffers land in the lower half of
the 47-bit address space on this x86-64 guest.

The `managed_large.cu` test covers 4, 16, 64, 128, 256 and 512 MiB.
At each size the CPU initializes every word, GPU kernels modify it, and
the CPU checks the result. A second pass copies the buffer to device
memory, modifies it again and checks every word after copying back.
The reuse probe keeps a 4 MiB buffer live while allocating, touching
and freeing 96 small buffers, then 320 buffers of 432–438 MiB each.
The large phase maps about 136 GiB cumulatively and checks both endpoints
and the retained buffer each time. A second process repeats the small
phase and eight large allocations in the same VM. The harness checks
that restored addresses were released and match their original length
and registration. The original large-only test exhausted the address
range at zero-based round 148 while nvproxy completed all 160 rounds.
The final phase holds 512 managed mappings of 2 MiB each and 24 pinned
buffers simultaneously on an 8 GiB guest with an 8 GiB GPU budget.
It replaces the last mapping and checks a word in
each allocation before freeing it. The quota probe separately fills the
default 512 MiB budget with two mappings, checks rejection above the budget,
then frees one, retries and verifies both values. A larger test uses a
single 1 GiB buffer and checks both allocation orders against the shared
budget. In a separate boundary run, the guest driver returned CUDA
error 999 on the 513th 2 MiB mapping.
nvproxy accepted that allocation without the VM budget.

The managed quota probe first kills a child holding 4 GiB of device
memory and a 1 GiB managed buffer. The parent waits for a pipe notification
after readback, sends SIGKILL, reaps the child and allocates both buffers
again. An external kill reproduced interrupted vsock receives during exit
even when the next allocation succeeded. The harness checks the release
acknowledgements too. During task exit a kernel worker performs the entire
exchange with the usual socket timeouts. The caller waits before dropping
its references. No interrupted command is sent twice.

The [toolkit test](#stock-cuda-toolkit)
builds a temporary private bundle and runs each guest probe through
`machine run --cuda`. A wrapper captures the supervised broker's trace
on the host for resource accounting.

The contexts probe creates one primary and three additional CUDA contexts
in one process. It replaces a middle context three times, reading every
word of all four 1 MiB buffers after each replacement. It then keeps the
primary context alive while three threads concurrently create, use and
destroy their own contexts. On the RTX 5070 Ti with NVIDIA 620.85.02 both
backends passed. The guest released 40 pins and 240 mappings.

With `CUDA_TEST_MANY_IPC=1`, the same probe also runs with 24 live
contexts. The VM alone checks that creating a 25th returns
`CUDA_ERROR_OUT_OF_MEMORY`. Both backends then replace contexts and
validate the data. Twelve rounds of three concurrent threads exercise
mapping contention while the primary stays live. With 24 initial contexts
and three replacements this creates 63 semaphore pools in total. The VM
uses 8 GiB of guest RAM and a 10 GiB device budget.

The guest prepares driver memory windows under the control lock before
mmap. This avoids waiting on a concurrent ioctl that may need the same
process's memory map lock during a user copy. The mapping descriptor
consumes its prepared result once. UVM semaphore mappings use a separate
lock that never spans a user copy.

The virtual memory probe changes a whole device allocation between
read/write, read-only and no access, queries permissions inside the
mapping and checks retained data after remapping. The read-only path
excludes partial mappings and pinned host buffers.

The same probe maps one allocation at 1,024 virtual addresses out of
order, removes the middle alias, writes through the first alias and
restores the middle alias as read-only. It checks every alias before
unmapping the entire reservation. On the RTX 5070 Ti, the original
broker returned error 999 on the 513th alias. The broker now indexes
reservations and mappings separately from physical allocation handles.
Each table grows on demand to at most 16,384 entries, subject to a
shared broker metadata budget. Lookup uses binary search. Inserting
or removing an entry in the middle moves the entries after it.
These aliases all reference the same physical allocation.

The final, untimed `vmm-pool` round holds 1,024 simultaneous 2 MiB
allocations. It checks a unique 32-bit stamp and the last byte of each
allocation before releasing them. The previous guest ran out of handles
at slot 512 despite enough free VRAM. The 8,192 handles cover up to
16 GiB at 2 MiB per allocation. Larger allocations can use more memory. Changing the slot
numbers requires rebuilding both the guest kernel and the broker.

With PyTorch 2.10.0+cu128 on the RTX 5070 Ti, set
`PYTORCH_ALLOC_CONF=expandable_segments:True` and retain 1,152 separate
1 MiB int32 tensors. The previous VM failed at 990 tensors with 8.76 GiB
reported free. Both the updated VM and nvproxy verified the first and last
word of every tensor twice, clearing the PyTorch cache between runs.
The broker and guest allocate the tables when a control stream requests
a device. Event watchers and UVM streams no longer allocate their own
copies. Releasing a device frees its tables. Imported references keep the
underlying allocation charged until the last reference is released.

To check descriptor overhead, run this from the test directory with the
device-enabled CLI, kernel and broker. Each round opens 320 control
descriptors together and then closes them.

```bash
image=$(mktemp -d)
mkdir "$image/bin"
cc -O2 -static idle-sessions.c -o "$image/bin/probe"
"$SMOLVM" machine run --cuda --mem 1536 --cpus 2 -I "$image" -- /bin/probe
rm "$image/bin/probe" && rmdir "$image/bin" "$image"
```

In a 1,536 MiB guest on Linux 6.18.55 the two rounds consumed 82,184
and 81,992 KiB before the change and 952 and 252 KiB afterward. These
are changes in system-wide free RAM, including unrelated kernel activity.
Both brokers served 640 connections using 320 session slots.

`vmm-pool` creates 28 adjacent 20 MiB allocations, sets access across the
whole range and fills 560 MiB. It checks a distinct first byte and the
last byte of each block outside the timed sections. On the RTX 5070 Ti
setup below, median times in microseconds for rounds 1–5 were

| Backend | Create | Map | Set access | Fill and sync | Unmap | Release and free |
|---|---:|---:|---:|---:|---:|---:|
| nvproxy, initial run | 624 | 29 | 1488 | 712 | 543 | 1266 |
| VM with guest agent relay | 2539 | 34 | 4974 | 744 | 3502 | 2774 |
| nvproxy, rerun | 460 | 21 | 853 | 699 | 379 | 589 |
| VM with direct vsock | 1821 | 37 | 4092 | 742 | 2485 | 1854 |

In a separate PyTorch 2.10 run with `expandable_segments:True`, eight
varying tensor sizes totaling 560 MiB produced matching sums and zero
reserved bytes after each cleanup. Median warm cycle time across three
cycles fell from 68.7 ms with the relay to 53.2 ms with direct vsock.
The paired nvproxy runs took 33.0 and 31.3 ms respectively. These short
runs include allocations, fills, reductions and cleanup. The direct path
still makes synchronous broker calls for each driver mapping operation.

### Synchronous memory operations

Protocol v3 reuses the guest-visible counter page for short bursts of
allocation, mapping and release operations. See the [device protocol](../../crates/smol-nvidia/README.md)
for the fallback and timeout rules. Rebuild the broker and guest together.

On the same RTX 5070 Ti, the 560 MiB probe took the following median
times in milliseconds. The first column sums the timed sections of each
round before taking the median. Readback and test stamps are excluded.

| Backend | Timed total | Create | Set access | Fill and sync | Unmap | Release and free |
|---|---:|---:|---:|---:|---:|---:|
| Direct vsock, v2 | 9.78 | 1.68 | 3.45 | 0.75 | 2.10 | 1.85 |
| Shared requests, v3 | 3.33 | 0.37 | 0.93 | 0.73 | 0.51 | 0.66 |
| nvproxy | 2.88 | 0.43 | 0.81 | 0.71 | 0.36 | 0.55 |

The comparison used two nvproxy launches and six launches per guest
version, alternating v2/v3/v3/v2 three times. All used host CPUs 1–6.
Each launch discarded round zero and measured five rounds. The reference
used the unsupported-driver override. The guest can spend up to 80 µs
spinning per operation before switching to sleep intervals. These latency
results do not establish CPU efficiency under contention.

In a separate PyTorch run with `PYTORCH_ALLOC_CONF=expandable_segments:True`,
the median warm cycle took 45.79 ms on v2, 40.40 ms on v3 and 28.32 ms on
nvproxy. Each cycle filled eight uint8 tensors of 35 through 105 MiB in
10 MiB increments, checked every tensor sum, emptied the cache and
synchronized. All nine cycles per backend ended with zero reserved bytes.
The median excludes the first cycle. The remaining difference includes
kernel launches and scalar readbacks.

### Paired memory streams

PyTorch alternates between releasing virtual ranges on the UVM stream
and freeing physical allocations on the control stream. Version 4 lets
those calls share a burst after both streams confirm their binding.
The toolkit runs `check-binding.c` to check stale generations, wrong
owners, duplicate confirmations and session reuse before opening a GPU.

On the RTX 5070 Ti, a separate comparison of the same 560 MiB PyTorch
workload used one warmup and 20 timed cycles per backend. Each cycle
created eight tensors with `torch.full`, read each `sum().item()`, dropped
the tensors and called `empty_cache()` followed by `synchronize()`.
The table shows independent medians in milliseconds.

| Backend | Allocate and fill | Reduce and read | Empty cache | Whole cycle |
|---|---:|---:|---:|---:|
| smolvm v3 | 6.24 | 22.07 | 10.68 | 38.97 |
| smolvm v4 | 4.99 | 20.83 | 6.16 | 32.13 |
| nvproxy | 3.36 | 20.23 | 5.48 | 29.39 |

Each cycle checked every sum and verified that reserved memory returned
to zero. The reference used the unsupported-driver override. These runs
measure one process on a single GPU.

On an RTX 5070 Ti with CUDA 13.5 and driver 620.85.02, both static and
shared Runtime builds passed the same kernel, cooperative launch, ordering
and graph checks as nvproxy. Both reported 12 resident blocks, two with
48 KiB of shared memory, and 24,576 bytes of available dynamic shared
memory.
The math probe matched the seeded cuRAND checksum (2788226106),
cuSPARSE product (28, 24) and cuSOLVER solution (1, 2).
The graph memory probe also matched all four driver and Runtime
memory counters and verified data after replaying explicit allocation,
copy and free nodes. NVIDIA's separate `graphMemoryFootprint` sample
released all memory after trimming. Its simultaneous stream peak varies
with scheduling. The `graphMemoryNodes` sample passed all six checks,
including the managed validation flag that previously failed to allocate.

Before the shared counter, the same shared Runtime binary ran on all three backends in rotating
order. These are medians of three runs on the same GPU, in microseconds.

| Measurement | nvproxy | smolvm shims | Test device |
| --- | ---: | ---: | ---: |
| Submit one kernel | 1.388 | 1.191 | 3.979 |
| Remaining wait after 2,000 kernels | 3.984 | 182.862 | 4.670 |
| Per kernel including the wait | 1.390 | 1.282 | 3.981 |
| Replay a 16-kernel graph | 12.300 | 12.618 | 12.436 |

The submission loop includes any backpressure. The remaining wait covers
the final error check and stream synchronization for the entire batch.
The test device spends most of the extra time inside the loop. This
measurement cannot attribute it to a particular VM exit or driver call.
With the counter, a subsequent shared Runtime run measured 3.314 µs per
submission and 12.419 µs per replay in the VM. The five-round Driver API
comparison below uses a different binary and a shorter batch.

### Streams and interprocess communication

The toolkit suite checks stream identity and priority, 260 event creations,
graph event ordering, and asynchronous allocation with up to 8,192 live
buffers. The IPC probe forks before CUDA initialization. Each child opens
the same handle twice, closes one reference and waits on an exported
event. The 4 KiB test uses one child. The 3 GiB test holds three imports
open concurrently. Each child changes a different word at the end of
the allocation. The parent checks all changes after the children exit.
The larger test checks guest NVML private usage before and after each
child closes its final handle. Only the producer owns the shared bytes.
Rebuild the guest kernel for this accounting fix.

Each reader closes its last reference and reopens the same live export
64 times. It checks its previous write on every cycle. The broker must
record 65 imports per reader, since the second simultaneous open shares
the first mapping. Timings are mean wall times per reader, in nanoseconds,
for CUDA open and close separately. They include scheduling delays and
exclude readback, writes and explicit synchronization.

Set `CUDA_TEST_MANY_IPC=1` for a 240 MiB export shared by 15 readers.
The guest uses eight vCPUs, 24 GiB RAM and a 10 GiB GPU budget.
Readers wait for each other before exiting in `ipc_many`. `ipc_blocking`
repeats the same checks after the producer and every reader select
`cudaDeviceScheduleBlockingSync` and query the effective flags. The `ipc_churn`
variant lets early finishers tear down their contexts during the timed
work of the other readers. Before interleaving memory requests, two
runs on the RTX 5070 Ti with driver
620.85.02 and the nvproxy unsupported-driver override measured these
means across 960 cycles per run.

| CUDA call | smolvm | nvproxy |
| --- | ---: | ---: |
| Open, readers stay alive | 2.52–2.58 ms | 0.52 ms |
| Close, readers stay alive | 2.60–2.62 ms | 0.38–0.41 ms |
| Open, readers exit | 5.05–5.42 ms | 1.20–1.68 ms |
| Close, readers exit | 4.64–4.88 ms | 1.11–1.81 ms |

The readers loop independently. `elapsed_ms` spans the first reader starting
its loop through the last one finishing. Each cycle opens the mapping,
reads and checks one word, writes an update, synchronizes and closes it.
`mean_use_us` covers the work between open and close. `max_cycle_ms`
is the slowest complete cycle across all readers, including scheduling
delays. Initialization and final verification are outside the timer.
The individual call means cannot be added to estimate
a synchronized PyTorch round. Both backends passed all readbacks.

In one full toolkit run per broker version, interleaving requests reduced
elapsed time in both cases. The nvproxy reference varied too, particularly
during worker exit. These runs do not establish a stable speedup during
teardown.

| 960 cycles | Previous | Interleaved | nvproxy range |
| --- | ---: | ---: | ---: |
| Readers stay alive | 413 ms | 359 ms | 62–65 ms |
| Readers exit | 1,907 ms | 1,479 ms | 288–369 ms |

### IPC wakeups

An earlier paired run on the RTX 5070 Ti with driver 620.85.02 and the reference
override measured the following times in milliseconds. Each row covers
960 cycles. The first three columns are per-cycle means. All 15 readers
remained alive until the end of the timed phase.

| Backend and scheduling | Open | Use | Close | Worst cycle | Group elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| nvproxy, default | 0.47 | 0.13 | 0.36 | 2.90 | 63.3 |
| Guest, default | 1.69 | 0.74 | 2.23 | 21.15 | 314.6 |
| nvproxy, blocking | 0.56 | 0.36 | 0.34 | 2.97 | 83.0 |
| Guest, blocking | 1.12 | 1.14 | 1.82 | 15.07 | 279.2 |

The timings include time waiting to be scheduled. The default guest spent
84% of the mean cycle opening and closing mappings. Each cycle touches
one word, so these measurements do not indicate GPU transfer bandwidth.

Protocol 23 wakes the broker through a KVM eventfd after the first
socket request binds a slot to a confirmed pair. In three alternating
runs of the 15-reader test on the same GPU, socket wakeups fell from
3,360–3,660 to 17 for 6,467 memory requests. Group elapsed time fell
from 267–288 ms to 79–99 ms. The workload and eight-vCPU guest were
unchanged.

A separate toolkit comparison used driver 620.85.02 and the nvproxy
unsupported-driver override. Each row covers 960 cycles, in milliseconds.

| Backend and scheduling | Open | Use | Close | Worst cycle | Group elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| nvproxy, default | 0.44 | 0.13 | 0.33 | 2.39 | 59.6 |
| Guest, default | 0.31 | 0.56 | 0.29 | 37.50 | 102.8 |
| nvproxy, blocking | 0.58 | 0.34 | 0.38 | 5.60 | 86.6 |
| Guest, blocking | 0.33 | 1.18 | 0.40 | 6.14 | 136.5 |

The guest spent less time opening and closing mappings on average.
The read, write and synchronization between those calls took longer.
With readers exiting independently, the guest took 87.9 ms and nvproxy
291.1 ms. Context teardown overlaps that test and varies across runs.

### Worker exit during IPC

Driver cleanup took 13–28 ms per session in a trace. Several cleanups
could run consecutively while the other readers were still working.
The broker now leaves a close request on its socket while other sessions
submit memory bursts. It stops deferring after an 8 ms idle gap or 100 ms
of deferral. These are scheduling thresholds. Driver calls can take
longer. The broker still revokes mappings before acknowledging the close.
A sole owner can close immediately after its own last burst.

On the RTX 5070 Ti, three runs with concurrent notification slots and
immediate cleanup took 308–600 ms for the 15 readers' timed loops.
Five runs with the same slots and bounded deferral took 76–131 ms.
The slowest cycle in each run dropped from 181–346 ms to 11–30 ms.
The timing ends at the last reader's last cycle and excludes cleanup
that happens later. It measures disruption to active workers.

One paired run with both changes and the same reference override gave
these elapsed times for 960 cycles. The reference teardown time also
varies widely.

| 15-reader workload | nvproxy | Guest |
| --- | ---: | ---: |
| Readers stay alive | 65.7 ms | 92.2 ms |
| Blocking synchronization | 80.2 ms | 116.7 ms |
| Readers exit independently | 374.1 ms | 129.0 ms |

### Replacing IPC consumers

`CUDA_TEST_MANY_IPC=1 bash check-toolkit.sh` also runs `ipc_replace`.
One process owns a 64 MiB CUDA allocation. It hands the same handle
to 24 successive consumers, one at a time. Each increments a shared
word, synchronizes and signals the owner. Half receive SIGKILL while
holding the import. The rest close it normally. The owner repeatedly
reads the word and an adjacent guard until each process exits.

One RTX 5070 Ti run with driver 620.85.02 and nvproxy's unsupported-driver
override gave these means over 24 replacements per run. Ready time starts at
handle delivery to an already forked worker and includes CUDA startup.
The last column averages each exit's slowest eight-byte read.

| Backend | Ready | Exit | Mean worst read |
| --- | ---: | ---: | ---: |
| nvproxy | 114.26 ms | 39.89 ms | 65.0 µs |
| Guest, previous broker | 176.57 ms | 48.00 ms | 17,148.1 µs |
| Guest, interleaved release | 173.90 ms | 50.54 ms | 5,546.1 µs |

All runs retained every update. Both guest runs released 100 pins and
600 mappings. Moving descriptor close to another thread still blocked
the channel token query for about 17 ms. Releasing channels individually
lets the broker handle other workers' submissions between driver calls.
Final UVM address space release still took about 5 ms in a trace.

After interleaving individual channel releases, a second experiment
moved only the final UVM close to a confined helper thread. The mean
worst read fell from 4.72 to 3.03 ms, but one live channel token query
still took 3.23 ms during a 4.50 ms close. MiniLM's mean slowest request
across eight worker exits rose from 42.54 to 44.80 ms. The broker keeps
synchronous close and waits for driver validation on token changes.

Only orderly session closes with a live peer and no queued memory work
use interleaved release. A killed process can still close its driver
files through guest kernel teardown. The broker excludes the closing
session from channel lookup before handling notifications and waits for
descriptor close before acknowledging the guest. Failed releases fall
back to closing the descriptor. Error cleanup and broker shutdown never
dispatch notifications during teardown.

### PyTorch tensor sharing

On the RTX 5070 Ti, three consumers held a 3 GiB allocation under a
6 GiB guest device budget. Each of three runs on both backends passed.
The guest released 20 pins and 96 mappings per run. A separate PyTorch
2.10 test used seven spawned consumers to update disjoint slices of one
112 MiB FP32 tensor. The producer verified each update and an untouched
word per slice across 24 rounds on each backend.

Run `python tensor-ipc.py` in both environments with the default PyTorch
allocator. It repeatedly sends CUDA tensor views to one and then seven
spawned workers. Each adds a distinct value to its own 16 MiB slice,
leaving the first word untouched. The parent checks every word after
every round. Each worker reopens the storage on each transfer, then keeps
a view alive so PyTorch can reuse the same mapping, then drops the view
and resumes reopening. Each phase drops ten warmups and reports the
median of 70 rounds. All three phases use the same allocation and workers.
`round` ends when all workers reply. `verified` includes the parent checks.
`import`, `update` and `release` are per-round worker medians. Import includes
unpickling and release includes dropping the view. Only handles and timing
data pass through the pipes. `dispatch` measures the parent sending all views
and overlaps worker execution. For each round, `last_start` measures time
from the parent starting dispatch until the last finisher began unpickling.
`last_import`, `last_update` and `last_release` follow that same worker.
`collect` runs from its final timestamp until the parent receives all replies.
These intervals include scheduling delays. Their independently reported
medians need not sum to the median round time.

For the larger case run `python tensor-ipc.py 8 15` on each backend.
After both jobs exit successfully, compare their logs with
`bash check-tensor-ipc.sh nvproxy.log guest.log broker.log`. Omit the
last argument if the guest log includes broker diagnostics. Capture one
broker lifetime per test. The checker requires matching worker counts,
phase order, completion, and release of guest mappings and pins. Each
worker imports once per round in both reopen phases and once across the
retained phase, for 161 imports including warmups. The 8 and 15 worker
run therefore requires 3,703 successful imports. Reported medians and
interpolated p95s exclude warmups. A guest/reference ratio above one
means higher median latency in the guest.

A protocol 23 run on the same RTX 5070 Ti verified all 3,703 imports
and released 169 pins and 576 mappings. Median round times in milliseconds
include dispatch and collecting the results.

| Workers | Phase | nvproxy | Guest |
| ---: | --- | ---: | ---: |
| 8 | Reopen | 1.84 | 2.79 |
| 8 | Retain | 1.40 | 1.43 |
| 8 | Reopen after release | 1.53 | 1.81 |
| 15 | Reopen | 3.26 | 4.39 |
| 15 | Retain | 2.11 | 2.06 |
| 15 | Reopen after release | 2.78 | 3.36 |

With concurrent notification slots and bounded close deferral, two
alternating comparisons gave 4.20 and 5.14 ms for the 15-worker reopen
phase, against 4.68 and 4.57 ms before. These samples do not establish
a PyTorch throughput gain. All four runs verified 3,703 imports each.

The producer also uses CUDA, so these runs exercise nine and sixteen
simultaneous GPU processes. Previously the ninth process could collide
with an existing address range during import. Giving the broker more
sessions alone reproduced the failure. With sixteen guest address layouts
and 768 broker sessions the two phases peaked at 396 and 704 sessions
in separate runs. The current KVM bridge reserves 730 slots.

The broker now interleaves ready memory slots from the same poll instead
of waiting for each stream's next request before serving its neighbors.
On the RTX 5070 Ti, we ran the new broker twice with the previous broker
between runs. Each guest had eight vCPUs, 24 GiB RAM and a 10 GiB GPU
budget. A separate nvproxy run used the unsupported-driver override for
620.85.02. All three guest runs released 169 pins and 576 mappings.
Times are median PyTorch round trips. Retained views showed mixed results.

| Consumers | View lifetime | Previous | Interleaved | nvproxy |
| ---: | --- | ---: | ---: | ---: |
| 8 | Reopen | 3.68 ms | 3.10–3.21 ms | 1.81 ms |
| 8 | Retain | 1.52 ms | 1.39–1.46 ms | 1.39 ms |
| 8 | Reopen after release | 3.02 ms | 2.51–2.53 ms | 1.50 ms |
| 15 | Reopen | 7.32 ms | 6.31 ms both runs | 3.20 ms |
| 15 | Retain | 2.43 ms | 2.12–2.45 ms | 2.28 ms |
| 15 | Reopen after release | 7.20 ms | 5.25–5.48 ms | 2.78 ms |

The broker also checks for one GPU notification between memory passes.
It waits for neither a socket byte nor a second launch, validates the
channel afresh, and defers notifications on error until session cleanup.
Repeating the same test in new–previous–new order gave these medians.
All three guest runs recorded 25,820 notifications and released 169 pins
and 576 mappings each. The reference used the same driver override.

| Consumers | View lifetime | Previous | Between passes | nvproxy |
| ---: | --- | ---: | ---: | ---: |
| 8 | Reopen | 3.28 ms | 2.92–3.01 ms | 1.80 ms |
| 8 | Retain | 1.38 ms | 1.36–1.44 ms | 1.42 ms |
| 8 | Reopen after release | 2.66 ms | 2.39–2.46 ms | 1.50 ms |
| 15 | Reopen | 6.55 ms | 6.01–6.28 ms | 3.27 ms |
| 15 | Retain | 2.24 ms | 2.25–2.29 ms | 2.15 ms |
| 15 | Reopen after release | 5.09 ms | 5.05–5.06 ms | 2.79 ms |

The last finisher in the 15-worker reopen phase spent a median 2.87 ms
importing its view in the second new run and 0.42 ms under nvproxy.
Import includes unpickling and scheduling. These timings alone cannot
attribute the gap to the driver.

On an eight-core i7-9700 with the same GPU and driver, reducing the guest
from eight vCPUs to six left more CPU time available for host work. The
15-worker results below are median / p95 milliseconds from one run per
configuration. Both guests passed the 3,703-import check. No CPUs were
pinned. The reference used the host with the unsupported-driver override.

| Mapping lifetime | 8 vCPUs | 6 vCPUs | nvproxy |
| --- | ---: | ---: | ---: |
| Reopen | 6.17 / 9.64 | 4.97 / 6.11 | 3.20 / 3.78 |
| Retain | 2.42 / 2.87 | 2.16 / 2.58 | 2.13 / 2.52 |
| Reopen after release | 5.13 / 9.16 | 4.17 / 7.47 | 2.74 / 3.30 |

Repeating the 15-reader comparison with the mixed-channel mailbox fallback
gave the following results. Both VM runs verified 3,703 imports across the
eight- and fifteen-reader tests. The reference used the same host and
driver override. These are individual runs, with no CPU affinity settings.

| Mapping lifetime | 8 vCPUs | 6 vCPUs | nvproxy |
| --- | ---: | ---: | ---: |
| Reopen | 5.93 / 8.23 | 5.14 / 6.74 | 3.57 / 3.97 |
| Retain | 2.33 / 2.81 | 2.34 / 2.81 | 2.27 / 2.61 |
| Reopen after release | 5.04 / 8.43 | 4.19 / 5.50 | 3.00 / 3.58 |

For CPU sizing, leave room for the broker and VMM when many workers
open and close mappings. Test the actual workload before reducing vCPUs.
The retained case here showed little sensitivity to the CPU count.

Seven workers on one RTX 5070 Ti gave the following range of median round
times across two runs per backend (PyTorch 2.10, driver 620.85.02,
nvproxy unsupported-driver override, eight guest vCPUs).

| Mapping lifetime | smolvm | nvproxy |
| --- | ---: | ---: |
| Reopen each time | 3.67–3.80 ms | 1.59–1.62 ms |
| Keep one view alive | 1.40–1.92 ms | 1.33–1.35 ms |
| Reopen after release | 3.13–3.14 ms | 1.36–1.39 ms |

The retained view keeps the original allocation alive. Only use this
pattern when the producer and consumers agree on the buffer lifetime.

The broker now uses level-triggered epoll for control sockets. It still
polls the GPU driver descriptors directly and rechecks their current owners
before delivering events. An idle worker can keep dozens of sockets open.

With protocol 14 on the same RTX 5070 Ti, seven consumers opened 352
session slots at peak. Two runs each in new–old–old–new order measured these
median round trips over 70 samples per phase. The nvproxy column is one
separate run with the unsupported-driver override.

| Tensor view lifetime | Previous | Socket queue | nvproxy |
| --- | ---: | ---: | ---: |
| Reopen each round | 3.69–4.08 ms | 3.18–3.19 ms | 1.81 ms |
| Keep a view alive | 1.47–1.58 ms | 1.22–1.24 ms | 1.48 ms |
| Reopen after release | 3.15–3.20 ms | 2.83–2.86 ms | 1.60 ms |

Single-consumer results varied. The last phase took 0.75–0.79 ms before
and 0.72–0.89 ms after the change. Each worker verified the update and
the parent checked the full tensor and untouched guard words each round.

Protocol 15 gives concurrent workers separate request slots and uses the
same path for CUDA IPC and mapping operations. The broker still handles
one driver call at a time. Two more runs per guest version on the same
card gave these seven-worker medians. The reference is the same single
nvproxy run as above.

| Tensor view lifetime | Protocol 14 | Protocol 15 | nvproxy |
| --- | ---: | ---: | ---: |
| Reopen each round | 3.37–3.48 ms | 3.01–3.37 ms | 1.81 ms |
| Keep a view alive | 1.42–1.46 ms | 1.31–1.54 ms | 1.48 ms |
| Reopen after release | 2.82–3.05 ms | 2.30–2.31 ms | 1.60 ms |

Single-worker reopen after release took 0.71–0.86 ms before and
0.65–0.76 ms after. Retained views showed no consistent improvement.
Longer polling on IPC and range operations can cost guest CPU time.

With the same one- and seven-worker workload and protocol 15, allocating
tables on demand reduced peak broker anonymous resident memory from
76.1 MiB to 4.1–4.2 MiB. These are two launches per build in
new–old–old–new order, sampling `RssAnon` from the broker's
`/proc/PID/status` every 80 ms. The metric excludes guest kernel memory,
shared mappings and VRAM. Both builds finished in 17.5–18.0 seconds.

In separate PyTorch tests, a spawned worker updated a slice of a 64 MiB
CUDA tensor 256 times on both backends. The producer verified the updates
and the untouched first element. With expandable segments enabled,
the nvproxy reference denied the receiver's `pidfd_getfd` call.

With protocol 18, `PYTORCH_ALLOC_CONF=expandable_segments:True python tensor-ipc.py 1`
passed in the guest on the RTX 5070 Ti. The broker recorded 161 descriptor
imports over 240 verified rounds and released 15 pins and 48 mappings.
Repeating with seven workers passed all 240 rounds. The 112 MiB tensor
spanned six allocations, yielding 6,762 descriptor imports across the
seven readers. The guest released 57 pins and 192 mappings.
Use the default allocator for the paired timing comparison above.

To check the expandable allocator in a fresh guest process, capture the
guest output and broker log separately. Use PyTorch 2.10 with 20 MiB
large segments. Run the checker on the host after the VM exits.

```bash
# Guest
PYTORCH_ALLOC_CONF=expandable_segments:True python tensor-ipc.py 15

# Host
bash check-tensor-ipc.sh --expandable guest.log broker.log
```

Each worker receives a 16 MiB slice but imports the entire 240 MiB
backing tensor. The checker requires 12 exports and 28,980 successful
imports (15 workers × 161 opens × 12 segments), then checks cleanup.
One eight-vCPU run on the same GPU released 113 pins and 384 mappings.
Median round times were 42.76 ms reopening, 2.59 ms retaining the view,
and 40.71 ms reopening after release. The nvproxy run with one reader
stopped at `pidfd_getfd` on this host, so this check reports guest
timings only.

The single-GPU guest reads 84 bytes from each 9,264-byte UVM external
mapping request. The address range, first GPU attribute and trailing
handles are sufficient because the guest rejects counts other than one.
The remaining 255 unused attributes stay in userspace. The broker still
constructs the full, zero-initialized host request and validates ownership.

Legacy CUDA IPC imports require ordinary allocations explicitly exported
in the same broker. The broker resolves guest IDs to its own live driver
objects. It never grants a host-wide share. The VM budget counts a backing
allocation once until the last reference closes. Each imported handle
and descriptor entry counts toward the 8,192-handle limit. This assumes
mutually trusted processes inside a single disposable VM.

### CuPy stream callbacks

Run `python cupy-streams.py /out/power.npy` separately on each backend.
Use CuPy 14.3.0, NumPy and the same CUDA libraries. Compare the saved
arrays with `cmp`. Each round transfers 128 MiB of pinned FP32 sensor
data, runs 8,192 real FFTs, reads back band power and checks 16 host
callbacks in order within their respective streams. Inputs rotate between
rounds. NumPy verifies every result outside the timed interval.

On the RTX 5070 Ti with driver 620.85.02 and the nvproxy driver override,
one warmup and 100 measured rounds gave these times. The guest used four
vCPUs, 20 GiB RAM and a 10 GiB device budget.

| Backend | Median | p95 |
| --- | ---: | ---: |
| nvproxy | 11.559 ms | 11.785 ms |
| Guest before preserving readiness | 100.014 ms | 102.172 ms |
| Guest after, run 1 | 11.575 ms | 11.724 ms |
| Guest after, run 2 | 11.562 ms | 11.733 ms |

The old broker polled driver descriptors during a launch burst and
discarded the result. A driver event could disappear before the next
poll, delaying a callback. A 2 ms poll timeout still produced a 100 ms
median. The broker now dispatches each saved result before polling again.
Mixed turns finish handling control requests and accepts before refreshing
the watch list. Both fixed runs matched the nvproxy output byte for byte.

### ONNX Runtime image inference

For [#2941](https://github.com/smol-machines/smolvm/issues/2941), first
check that cuDNN can return the same non-default stream created by the
CUDA runtime and exports the LRN entry point needed at load time. Use the
workload's cuDNN and CUDA runtime libraries on both backends.

```bash
cc -O2 -Wall -Wextra -Werror cudnn-stream.c -L"$CUDNN_LIB_DIR" -L"$CUDART_LIB_DIR" \
  -l:libcudnn.so.9 -l:libcudart.so.12 -ldl -o cudnn-stream
LD_LIBRARY_PATH="$CUDNN_LIB_DIR:$CUDART_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ./cudnn-stream
```

Then run `python onnx-inference.py --conv` inside each sandbox. This
standalone check uses NumPy, ONNX and ONNX Runtime GPU. It generates
the FP32 graph and inputs, disables CPU fallback, verifies Conv placement
in the ORT profile and compares all values against a CPU convolution
(rtol 1e-4, atol 1e-5). Compare the printed output digests.

On the RTX 5070 Ti with ONNX Runtime GPU 1.23.2, the stream check passed
and the `[1, 4, 8, 8]` outputs matched byte-for-byte across smolvm and
nvproxy with cuDNN 9.10.2 and 9.29.0.40. The Arch cuDNN 9.29 build
required `libcublasLt.so.13` even though ORT used CUDA 12. With only
`libcublasLt.so.12` the stream check passed but Conv failed loading
`cublasLtGetVersion`. Adding the CUDA 13.5.1 library alongside it fixed
the workload without a driver or VM change.

Use the same ImageNet ResNet-18 ONNX model (one FP32 NCHW input, 1,000
logits), RGB image and CUDA libraries in both environments. Run the
following inside each sandbox with separate writable output directories.

```bash
python onnx-inference.py resnet.onnx image.jpg /out/profile.npy --profile --requests 12
python onnx-inference.py resnet.onnx image.jpg /out/pred.npy --requests 500
python onnx-inference.py resnet.onnx image.jpg /out/pred.npy --requests 80 --resident 8
```

The probe alternates the image and its horizontal reflection. It rejects
CPU fallback, checks each output against ordinary inference and saves both
reference predictions. The profiling run also checks operator placement.
Compare the files with `cmp nvproxy/pred.npy guest/pred.npy`.

On an RTX 5070 Ti, driver 620.85.02, ONNX Runtime GPU 1.23.2 and cuDNN
9.10.2, both profiles showed only CUDA operators. The saved outputs were
byte-identical. The guest used 4 vCPUs, 20 GiB RAM and a 10 GiB device
budget. nvproxy used the unsupported-driver override. Each backend had
its own populated CUDA cache. One unprofiled run measured 500 requests
per mode after four warmups, including upload and readback.

| Mode | Guest median / p95 | nvproxy median / p95 |
| --- | ---: | ---: |
| Ordinary | 0.940 / 1.033 ms | 0.756 / 0.782 ms |
| CUDA I/O binding | 0.956 / 1.069 ms | 0.771 / 0.806 ms |
| Binding with graph replay | 0.861 / 0.897 ms | 0.730 / 0.751 ms |

In a separate persistence check, the first bound inference took 56.34 s
with an empty guest cache. After stopping and starting the same machine
the private cache retained 131,775,522 bytes and the first bound inference
took 1.16 s. This excludes VM startup and session construction. Cold times
varied substantially across runs. No live model or GPU state was restored.

With `--resident 8`, each measured group queues eight separate inferences
on preloaded inputs with provider synchronization disabled during submission.
The probe rotates inputs between groups, synchronizes outputs, reads back
all eight predictions and checks each against ordinary inference. Submission
time overlaps GPU work and is included in the total. The following medians
cover 80 groups after four warmups on the same hardware.

| Eight requests | Guest | nvproxy |
| --- | ---: | ---: |
| Submit | 5.549 ms | 3.389 ms |
| Through readback | 6.563 ms | 5.233 ms |

The guest still took 25% longer with input uploads excluded. Requiring
two consecutive mailbox submissions before eventfd registration reduced
the guest batch median to 5.569 and 5.512 ms in two runs bracketing a
6.566 ms baseline. Neither modified run registered an eventfd.
The counter carried 104,197 of 105,844 notifications in the latter run.

The consecutive-post rule slowed MiniLM because frequent mailbox
submissions were separated by short runs of counter deliveries. Counting
posts within each window instead kept the ONNX batch at 5.482 ms without
registering an eventfd. In paired MiniLM worker recovery runs, the mean
of the eight exit-phase medians fell from 5.40 to 4.05 ms. Both runs
matched all 1,152 reference batches. The worst request in the revised
run still took 46.72 ms.

A separate polling experiment extended the broker wait from 80 to 128 µs on
channel changes after a 160–1,000 µs gap. Across three paired runs of the
500-request probe, median graph latency fell from 0.864 to 0.822 ms,
but bound latency rose from 0.931 to 0.988 ms and broker CPU time rose
from 1,178 to 1,233 ms per run. The default wait remains unchanged.

### JAX training

Run the same command in both environments with JAX 0.6.2, the CUDA 12
plugin, cuDNN and a CUDA toolkit on the library and tool search paths.
Use the CIFAR-10 binary archive and distinct output directories.

```bash
JAX_PLATFORMS=cuda python jax-cifar.py cifar-10-binary.tar.gz /out/logits.npy
```

Each epoch runs 200 Adam updates on 50,000 images. The program synchronizes
before timing and at each epoch boundary, then checks finite logits and at
least 55% accuracy on the 10,000 held-out images. XLA queries NVML during
startup. Rebuild the guest kernel with the fabric probe handler. The
single-GPU guest reports no fabric and exposes no host cluster identifier.

One run per configuration on an RTX 5070 Ti with driver 620.85.02 and the nvproxy
unsupported-driver override gave the following results. The guest had
4 vCPUs, 20 GiB RAM and a 10 GiB GPU budget. The first epoch includes XLA
compilation and autotuning. Warm times use the median of epochs 2–5.

| Backend | Preallocation | First epoch | Warm epoch | Accuracy |
| --- | --- | ---: | ---: | ---: |
| nvproxy | default | 19.25 s | 82.46 ms | 63.09% |
| smolvm | default | 12.14 s | 80.46 ms | 63.10% |
| nvproxy | off | 19.62 s | 81.31 ms | 63.64% |
| smolvm | off | 12.04 s | 80.17 ms | 63.31% |

The guest's default allocation was 7.5 GiB (8,053,063,680 bytes). The
broker released all 8 pins and 24 mappings. Set
`XLA_PYTHON_CLIENT_PREALLOCATE=false` to reproduce the last two rows.

Default tuning produced different logits. For an exact comparison with
preallocation off, append
`--xla_gpu_deterministic_ops=true --xla_gpu_autotune_level=0` to
`XLA_FLAGS` in both environments, rerun and compare the two files with
`cmp`. All 100,000 FP32 logits matched byte for byte at 63.25% accuracy.
These settings raised warm epoch times to 4.79 s on nvproxy and 4.76 s
in the guest. Use them only for the correctness check.

### GPU monitoring

Before creating a context, `attributes.c` compares every CUDA device
attribute ID below `CU_DEVICE_ATTRIBUTE_MAX` against nvproxy. All 161
return codes and values matched with CUDA 13.5 on the RTX 5070 Ti.
CUDA's two-domain query needs both selectors to report the typical GPU
clock (2,452 MHz) and memory clock (14,001 MHz). The broker supplies a
fixed request for these domains. Rebuild the broker and guest kernel
together for this query. NVIDIA's Runtime `deviceQuery` also matched
apart from the guest's configured 6 GiB memory budget.

The toolkit runs `monitor.c` with stock NVML in nvproxy and the guest. It
keeps the same session open for bursts of 5,000 utilization queries and
4,100 performance-state queries. Each burst is followed by eight reads
spaced 5 ms apart. Finally, 2,050 alternating pairs of these queries
exercise 4,100 uncached requests on that session.
It compares hardware fields and checks ranges for live readings. The broker used to
disconnect after 4,096 requests. It now handles one request per ready
session per poll with a 1,152-session limit. Only new RM roots and
pinned buffers consume IDs. Closing them never recycles an ID. On driver
620.85.02 both reported 8,960 cores, a 256-bit bus, 3,090 MHz maximum SM
clock, 14,001 MHz maximum memory clock and a 300 W enforced power limit.
The RTX 5070 Ti also returned GPU and memory utilization, fan speed,
current clocks, performance state, PCIe width, power draw and temperature
in both whole and fractional degrees. Samples taken at different times
can differ even on an idle device.

Each session can reuse the last successful utilization or performance-state
sample for up to 1 ms after receiving it. The query and selector must match.
Hits do not renew the deadline. Any other broker exchange on that session
invalidates the sample. Memory accounting, power and temperature queries
still go to the broker.

On the RTX 5070 Ti, the performance-state burst averaged 645 µs per call
before sample reuse and 1.58 µs with reuse. The corresponding nvproxy runs
averaged 0.86 and 1.99 µs with the unsupported-driver override.
The full toolkit rerun measured 1.28 µs in the guest and 4.49 µs on
nvproxy. These are individual runs. Burst timings do not predict the cost of
periodic monitoring or the throughput of training and inference.

The monitor compares the legacy and extended NVML PCI identities and
checks the PCI class and subclass against nvproxy. The CLI checks all six
PCI identity fields from `nvidia-smi --query-gpu` against the single GPU
on the host. Device enumeration alone can succeed with missing PCI data.

The monitor also reads clock event reasons, video clocks, temperature
margin and encoder, decoder, JPEG and optical flow utilization. The CLI
checks power cap, thermal slowdown and sync boost counters. These are
device-wide measurements. A successful utilization read says nothing
about whether applications can encode or decode video in the guest.

For a wider comparison, run the same 620.85.02 binary on each backend.
Generate the field list once and use the same order for both runs.

```bash
fields=$(nvidia-smi --help-query-gpu | awk -F'"' '/^"/ && $2 ~ /^[[:alnum:]_.-]+$/ {print $2}' | sort -u | paste -sd, -)
nvidia-smi --query-gpu="$fields" --format=csv
```

On the RTX 5070 Ti, nvproxy reported values for 87 of 256 fields after
excluding unavailable, error and deprecation responses. With protocol 13
the guest reported all 87. The two previously missing fields, board
serial and InfoROM checksum validation, matched the reference. The test
card reported a placeholder serial of zero. The toolkit compares NVML
return codes without logging the identifier. The reference used the
unsupported-driver override for driver 620.85.02.
This measures field availability only. Clocks and utilization fluctuate,
and guest memory totals reflect the configured GPU budget.

The test also compares VBIOS and InfoROM versions, the temperature
slowdown threshold and adaptive clock status. It checks that the device
energy counter is nonzero and does not decrease across the session.
Energy measures the physical GPU, including other activity on it. It
cannot attribute power use to a VM. The energy sensor mask and thermal
selectors were validated on the RTX 5070 Ti with driver 620.85.02.
Other boards may report unsupported sensors. Rebuild both the broker
and guest kernel when updating the query tables. The toolkit checks
the query tables for tag collisions with object allocation and release.

A separate PyTorch check multiplied two 2,048 by 2,048 FP32 matrices
while sampling `torch.cuda` utilization, memory usage, temperature, power
and clock rate. Both backends verified the output. GPU utilization rose
from 0% to 99% in the VM and from 0% to 100% under nvproxy. The VM
released all seven pins and 24 mappings.

The guest sends a template index. The broker constructs a fixed read
request in zeroed host memory. No raw telemetry page is mapped. These
measurements describe the entire card and can reveal other activity.
Use a dedicated GPU. The templates cover the observed board and driver
combination. They have not been audited for cross-tenant use.

## Kernel check

The compute probe needs nvcc and xxd. Set CUDA_ARCH for the target GPU
(default sm_120), or set AFFINE_CUBIN to an already assembled affine.cu.
To compile the same check for native execution and an nvproxy container,
run the following from this directory. Execute the resulting probe with
no arguments on each target. Only the smolvm test image uses `--guest`.

```bash
work=$(mktemp -d)
nvcc -arch=sm_120 --cubin affine.cu -o "$work/affine.cubin"
(cd "$work" && xxd -i affine.cubin >affine.h)
cc -Wall -Wextra -Werror -DCHECK_CONTEXT -DCHECK_COMPUTE -I"$work" \
    -I../../crates/smol-nvidia/native guest.c -o "$work/probe" -ldl
"$work/probe"
AFFINE_CUBIN="$work/affine.cubin" bash run.sh compute
```

Run `bash check-compute.sh` for five rotating-order rounds. As with
`check-discovery.sh`, set `REFERENCE_RUNNER` to include nvproxy. The
guest check verifies direct counter delivery and cleanup. A separate
`compute-eventfd` run disables the initial counter to exercise KVM
ioeventfd and its shared counter fallback. Both runs require mailbox
traffic and release of all mapped allocation windows and pinned buffers.

The probe uploads 65,536 unsigned words, launches one warmup kernel,
then times 100 launches with a context sync after each and another 100
with one final sync. The paced phase adds eight groups of 32 synchronized
launches. Each group holds a temporary 16 MiB allocation. Each launch
follows a 50 µs CPU busy wait. The reported `paced_sync` excludes the
allocation, free and busy wait. The probe downloads the result and checks
every word against 457 CPU iterations. Timings exclude setup, transfers
and verification.

Five rotating-order runs per backend passed on an RTX 5070 Ti with
driver 620.85.02. Median wall time per launch in microseconds follows.

| Backend | Sync each | Batched per launch | Submit per launch | Final wait for whole batch | Paced sync |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native | 5.44 | 1.32 | 1.28 | 3.39 | 5.80 |
| nvproxy | 6.98 | 1.64 | 1.62 | 2.11 | 7.69 |
| smolvm test device | 7.94 | 2.81 | 2.76 | 4.80 | 10.48 |

The batched time includes the final wait divided across 100 launches.
Submission includes any backpressure. Each column is an independent
median. Before arming the counter at wakeup the guest medians for
synchronized, batched and paced launches were 9.72, 2.91 and 12.12 µs. This
nvproxy reference used the unsupported-driver override.

In five interleaved runs per guest build, arming the counter on wakeup
reduced median synchronized launch time from 9.35 to 7.29 µs, batched
time from 2.90 to 2.74 µs and paced time from 12.23 to 10.34 µs. One
baseline paced run averaged 95.19 µs. Median broker process CPU time
over the entire probe was 229 ms before and 226 ms after. This includes
initialization and teardown and does not isolate polling cost.

In a separate interleaved comparison of five VMs per build, enabling the
counter during paced mailbox polling reduced median paced latency from
38.78 to 21.88 µs. Batched time went from 3.00 to 2.95 µs. The broker's
median CPU time for the entire probe went from 547 to 524 ms. These runs
were noisy, with paced averages reaching 98.58 and 62.99 µs respectively.

In a separate five-round comparison on the same host, batched time
per launch fell from 3.141 to 2.909 µs. One baseline run reached
11.879 µs. With `REPS` set to 1,000 in `compute.h`, the corresponding
medians were 2.273 and 2.139 µs. The short MOV check alone measured
2.158 µs at 1,000 launches. The incremental effect of polling less
often was small relative to run-to-run variation.

All five guest runs released 24 allocation mappings and four pinned buffers.
Previous five-run medians for sync and batched launches were 9.74 and
3.88 µs with eventfd alone, 16.25 and 12.32 µs for the mailbox alone
and 32.45 and 30.52 µs for the synchronous socket path. The test does not establish
performance on larger models, asynchronous fault handling, or isolation
between tenants.

### Submission and CUDA Graph replay

The batch sweep runs in both directions because warmup changes submission
time. Across five runs the guest submitting thread recorded 216,080 minor
faults for 216,080 launches. Native CUDA and nvproxy recorded zero. Fault
counts alone do not isolate time spent handling notifications.

The same-stream test runs 100 dependent kernels eagerly or as one graph.
It synchronizes the input copy before using the nonblocking stream, excludes
capture and instantiation, warms up once, then times eight batches including
one wait per batch. It checks all 65,536 results after each mode.

| Backend | Eager batch | Graph replay |
|---|---:|---:|
| Native | 120 µs | 80 µs |
| nvproxy | 160 µs | 82 µs |
| KVM guest | 267 µs | 115 µs |

Five-run medians on the RTX 5070 Ti before extending the polling window.
Replay reduced guest minor faults from 800 to eight per timed run.
These are short synthetic kernels.

Allowing a 128 µs wait for spaced submissions reduced median replay
time from 107 to 92 µs in five interleaved runs per configuration.
Median broker CPU time across the full probe was 321 and 326 ms.
Restricting the extension to gaps of at least 64 µs kept replay at
92 µs in a separate five-run test against 82 µs under nvproxy.
