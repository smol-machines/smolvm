---
name: pack
description: Turns an image, or a machine already provisioned, into a single self-contained artifact that runs on another compatible host. Use when shipping a prepared environment as one file, when a packed artifact runs but the state installed into it is missing, when pack create fails because the VM it boots to pull or export could not start, when an older release refuses to export a branched machine, or when deciding whether to pack from an image or from a machine. Do not use it to keep a machine you re-enter, which is the dev-env packet, or to run untrusted code, which is the throwaway-machine packet.
---

# Packing a machine into a portable artifact

For macOS first-import performance, storage seed behavior and a file-heavy
reproduction, see [macOS storage seeds](references/macos-storage-seeds.md).

Verified on **smolvm v1.39.0** on macOS arm64, 2026-12-04, on **v1.38.2** on Linux aarch64, 2026-12-02, and on **v1.39.4** on Linux x86_64, 2026-12-05. Done means the artifact runs a command in a real VM and, for a machine pack, **the state you installed is still
inside it**.

**The assertion that matters is a value, not a boot.** A pack that lost its rootfs still boots,
still prints a guest kernel and still exits zero. The only thing that separates a good artifact
from an empty one is a marker written into the source machine before packing and read back out of
the artifact afterwards, which is what `pack-machine.sh` and `verify-pack.sh` do between them.

## Procedure

**1. Preflight.** Read-only: starts no VM, packs nothing.

```bash
scripts/preflight.sh
```

The lines to read are `exporter_memory_ok` and `image_vm_memory_ok`: both pack paths boot a helper VM before they
write anything. `pack create --image` pulls in a VM fixed at 4 vCPUs and 8192 MiB on every release here.
`pack create --from-vm` boots an export helper fixed at 8192 MiB through v1.16.1, whose failure was a bare `agent did
not become ready within 30 seconds`; from v1.16.2 it asks for 4096 MiB (on Linux half the available memory when that
is less, never under 1024), `SMOLVM_EXPORT_HELPER_MEMORY_MIB=<MiB>` sets it, and a failed start says `The export helper
asked for N MiB of memory` and names the variable. `exporter_memory_mib` is the figure this binary will ask for, except
under a cgroup memory limit on Linux, where smolvm asks for less. From v1.16.1 the helper reuses the machine's cached
image layers (`Reusing the machine's cached image layers...`); on macOS arm64 on v1.16.1, 2026-09-15, that export took
1.2 s with `exporter_memory_ok=no`. Both lines warn and do not gate: see "What the memory lines do and do not promise".

**2. Pack from an image**, when you want a runnable artifact of a stock image.

```bash
scripts/pack-image.sh                       # alpine, ./from-image
scripts/pack-image.sh python:3.12-alpine ./mypack
```

This path boots the 8192 MiB pull VM, so `image_vm_memory_ok` is its line; `--mem` sets the
artifact's memory and does not reach that VM. **If you pass a custom output, pass it to the
verify step too** (`verify-pack.sh --image ./mypack`), or that step finds nothing at its defaults
and tells you so rather than passing.

**3. Pack from a machine you provisioned**, when the point is the state in it.

```bash
scripts/pack-machine.sh                     # smolskill-golden, ./from-vm
```

It creates the machine with a workload that stays up, waits for a value from it, writes a marker,
**asserts the marker on the source**, stops the machine and exports it. The source assertion is
not ceremony: packing a machine whose provisioning silently failed produces an artifact that runs
perfectly and contains nothing, and nothing downstream will tell you.

**Packing a machine that already exists**, the user's own rather than one `pack-machine.sh` made:
the script refuses any name without the `smolskill-` prefix, so run its sequence by hand. **Stop
the machine first**: `--from-vm` packs a stopped machine's snapshot and refuses a running one. A
`machine start` afterwards is how the machine comes back. A machine provisioned by hand is verified
with a file of the user's own: `--marker-path` names it and `--marker` its expected last line.

```bash
smolvm machine exec --name myapp -- tail -1 /root/provisioned.txt   # note the value on the source
smolvm machine stop --name myapp
smolvm pack create --from-vm myapp --output ./myapp-portable --single-file   # one file, no sidecar
scripts/verify-pack.sh --machine ./myapp-portable --marker-path /root/provisioned.txt --marker <that value>
smolvm machine start --name myapp                                    # the machine comes back
```

With no file of the user's to check, write the packet's marker before the stop,
`smolvm machine exec --name myapp -- sh -c 'echo PACKED_STATE_PRESENT > /marker.txt'`, verify
without `--marker-path`, and remove `/marker.txt` after the start.

`verify-pack.sh --machine` reads the marker out of a `--single-file` artifact as it does from a stub
with a sidecar. With no image artifact beside it, expect `image_pack=skipped` and
`result=artifacts_good (1 of 2 artifacts)`; the `what the artifact says it is` block reads the
sidecar, so a single file prints none.

**4. Verify.** Both halves.

```bash
scripts/verify-pack.sh
```

```
image_pack_is_a_vm=ok (Linux)
image_pack_second_run=ok (SECOND_RUN_OK)
pack_cache_entries=2
image_pack_reused_cache=ok (2)
machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)
machine_pack_is_a_vm=ok (Linux)
result=artifacts_good (2 of 2 artifacts)
```

`machine_pack_carried_rootfs` is the load-bearing line. The rest is context.

**Verifying nothing is not a pass.** Point it at artifacts that are not there and it says
`result=nothing_verified` and exits non-zero, because a green line over zero artifacts is the same
false clean the marker exists to prevent.

**5. Clean up.**

```bash
scripts/cleanup.sh --purge --artifacts ./from-image ./from-vm
```

`cleanup.sh` waits up to 20 seconds, polling the machine list, and prints `waiting=up to 20s`
first: an ephemeral machine's entry retires after its run returns.

It prunes each recorded machine while it still exists, deletes it, removes both stubs and their
sidecars, and runs `pack prune`, which keeps the five most recently used extractions, so the two
this procedure made stay; `smolvm pack prune --all` removes every unused one, theirs included.
**`smolvm machine prune` with no argument does not run on this release**; the form is
`--name <NAME>`.

## Forwarding the SSH agent to an artifact

From v1.18.1 the artifact's own `run` and `start` take `--ssh-agent`, the same bridge `machine
run` has: the guest gets `SSH_AUTH_SOCK=/tmp/ssh-agent.sock` and the host agent signs, so no key
enters the artifact or the VM.

```bash
./from-image run --net --ssh-agent -- sh -c 'apk add -q openssh-client; ssh-add -l'
./from-image start --net --ssh-agent
./from-image exec -- sh -c 'apk add -q openssh-client; ssh-add -l'
```

Measured on macOS arm64 on v1.18.2 with a throwaway key in a throwaway agent, and the artifact's
own `run --ssh-agent` again on v1.22.2: both forms listed that key's fingerprint from inside the
guest, a `run` without the flag had `SSH_AUTH_SOCK` unset, and with the host variable empty the flag stops before booting with
`--ssh-agent: SSH_AUTH_SOCK is not set. Start an SSH agent with: eval $(ssh-agent) && ssh-add`.
**Forward the agent only to an artifact you trust**: the guest can ask for signatures for as long
as it runs, and an artifact is a filesystem somebody else prepared.

## What an artifact is, and what it carries

```
Mode:       container
Image:      python:3.12-alpine
Platform:   linux/arm64
CPUs:       4
Memory:     8192 MiB
Checksum:   94baf297
```

That `Memory` is the **packed artifact's** runtime memory, which `pack create --mem` can set. It
is not the export helper's, which `SMOLVM_EXPORT_HELPER_MEMORY_MIB` sets from v1.16.2, nor the
image pull VM's, which is fixed at 8192 MiB.

A machine pack carries the root filesystem and the workload settings. It does not carry
`/workspace`, which lives on the storage disk, unless `pack create --from-vm --include-workspace`
is passed, nor host mounts, remote volumes or credential bindings (`pack create` warns about the
last two). From v1.29.0 ([#1693](https://github.com/smol-machines/smolvm/pull/1693)) it carries
the source machine's CPU and memory caps, unless `--cpus` or `--mem` on `pack create`, or the
Smolfile, override them; before v1.29.0 it did not.

## What the memory lines do and do not promise

A helper VM's memory is a **cap, not a reservation**, so a host reporting less available memory
can still pack. Measured on v1.14.6, when the export helper was fixed at 8192 MiB: the export
succeeded on a Mac whose preflight reported `free_memory_mib=4990`, and on v1.16.1 an export
completed in 1.2 s with `exporter_memory_ok=no`. On a small Linux host the fixed figure was the
binding constraint and the export failed with the unnamed ready timeout. So the preflight **warns
and does not block**, and `result=ready` with `exporter_memory_ok=no` or `image_vm_memory_ok=no`
means "this may work, and if it does not, here is why". From v1.16.2 the export helper's failure
names its figure, and a lower `SMOLVM_EXPORT_HELPER_MEMORY_MIB` is the fix; the image pull VM has
no such setting.

## Traps

Full detail with the evidence in `references/traps.md`. The ones that cost the most:

- **`--output` names the stub, not the sidecar.** Passing `--output foo.smolmachine` fails; the
  scripts refuse it before the CLI does.
- **"One file" needs `--single-file`, and the default is two.** By default `pack create` writes the
  stub plus a `.smolmachine` sidecar and the CLI says `Note: Keep the .smolmachine file alongside
  the binary`; the stub on its own prints smolvm's usage and exits. `--single-file` writes one
  executable with no sidecar, and its own help warns it `may have issues with macOS notarization`.
- **The stub takes a subcommand, and a bare `--` is rejected** with a tip that does not mention
  `run`. The working form is `./from-vm run -- sh -c '...'`.
- **`pack run` takes `--sidecar <PATH>`, not a positional path**, and getting it wrong reports
  that your sidecar is not an executable in `$PATH`.
- **Reported sizes understate the stub on disk**, by about 8.4 MB on Linux aarch64 and about
  10 MB on macOS arm64 on v1.14.6, 10.4 MB on macOS on v1.22.2: `pack create` prints its sizes,
  then signs the stub on macOS, then appends the compressed runtime libraries to it. The
  `Assets:` figure is accurate to a few KB.
- **A branched machine packs from v1.16.1, and carries both states**; v1.14.6 refused it at export.
  Start the source `--branchable`, `machine branch --from <src> --name <child>`, write a marker in the child, stop
  it, `pack create --from-vm <child>`, and the artifact prints the source's `BASE_STATE` and the
  child's `CHILD_ONLY`. The branch must be stopped before it will pack.
- **Branchability is decided at `machine start`, not at `create`.** `machine branch` against a
  machine started without it refuses with `was not started as branchable, so it has no
  copy-on-write memory to branch from ... branchability is decided at start time and cannot be
  turned on for an already-running machine`, and `machine create --branchable` is not a flag.
- **A checkpoint restore packs and carries its rootfs**, and the restore path is
  `machine create --from`. There is no `machine restore` subcommand. **On macOS before v1.20.0
  taking the checkpoint needs `--branchable`**, and the error, `guest RAM has no file-backed
  regions`, names neither the flag nor the precondition. From v1.20.0 a checkpoint file does not
  need it, and from v1.24.0 a `--store` capture does not either; only a branch does.
  `references/traps.md` has the releases. Linux
  aarch64 took one without it on v1.18.2. A machine created from a pack can be checkpointed from
  v1.18.0, and `create --from` restores the newest generation a checkpoint carries; `--at ~N` picks an earlier
  one, which `branch-and-checkpoint` covers.
- **`machine create --from` takes every option `--image` takes, and a Smolfile (`-s`).** The pack's
  CPUs, memory, command, environment, working directory, user, network and GPU are defaults: a
  flag replaces them, `-e` merges by name, and a command after `--` replaces the packed entrypoint and
  command together. From v1.38.3 the pack's CUDA is only a request (#2538): the guest reaches the
  host's CUDA only when the command that runs it passes `--cuda` (`references/traps.md`,
  Corrections). A secret the pack names has to be bound with `--secret-*` of the same name. A live
  checkpoint fixes its CPUs, memory, disks, devices, mounts, guest ports, DNS and workload, and a flag
  asking for something else fails naming it (`cpus cannot be set when restoring a live checkpoint`);
  its egress policy, host ports, labels, environment, stop, health and restart settings can be set.
  The same rules apply to the serve API and to the SDKs' `.smolmachine` images. Before v1.34 several
  flags were dropped on `--from` without an error.
- **A pack reached through `--image` turns on neither network nor GPU.** When a registry answers an
  image reference with a pack, `machine run`, `machine create` and the API give it a network or a GPU
  only when the caller asks (`--net`, `--gpu`); its own egress restrictions then still hold. `--from`
  and `registryRef` name a pack, and keep its defaults.
- **From v1.29.0 smolvm copies the installed agent rootfs into a `SMOLVM_DATA_DIR` root itself**
  when it starts; before v1.29.0 the variable moved where the rootfs was looked up and the
  installer did not write it there, so an isolated root needed the rootfs copied in first.

## Security defaults, and why they are the defaults

- **An artifact is a filesystem you are handing to someone else.** Whatever was in the source
  machine's rootfs is in the sidecar, including anything a provisioning step left in a shell
  history, a cache, or a file under `/root`. The marker this packet writes is deliberately inert;
  treat anything else you put in the source as published.
- **Packing does not narrow what the artifact may do.** The recorded entrypoint, command,
  environment and network setting come from the source, so a machine created with `--net`
  produces an artifact that expects a network. Decide that on the source, not afterwards. CPUs and
  memory are `pack create --cpus` and `--mem`, else the Smolfile, else, for a `--from-vm` pack from
  v1.29.0, the source machine's, else 4 and 8192 MiB.
- **The scripts pack only a machine they created**, named under the `smolskill-` prefix and
  recorded in a state file, and cleanup deletes only those and, through `--cascade`, any machine
  branched from one of them, whatever its name. Any other machine you or another session made by
  hand is never exported and never deleted.
- **`pack run` takes the forked boot path.** From v1.20.2 Ctrl-C or a kill of the CLI takes its VM
  with it: on macOS arm64 on v1.22.2 both processes of a packed `run` were gone 2 s after `SIGINT`
  and after `SIGKILL`. Before v1.20.2 a cancelled run left a VM the CLI could not see, and
  `cleanup.sh` is the way to stop one there; its process scan catches both VM shapes.
- **Nothing here escalates privilege**, edits smolvm configuration or touches `~/.smolvm`.

## Platform arms

- **macOS arm64**: verified on v1.39.0, v1.38.3 and v1.38.2, the SSH agent forwarding included; on v1.22.2 also a branched source, and
  a pack of a restored machine on v1.18.2. An extra `Signing binary with hypervisor entitlements`
  step runs here that does not on Linux.
- **Linux aarch64**: verified on v1.38.2 and v1.14.6, and partly on v1.39.0, below. Not run on v1.18.2 or v1.22.2: `pack create --image`
  failed with `agent did not become ready within 30 seconds`, with or without `--mem 1024`,
  because the pull helper does not take `--mem`, and the golden machine's start failed the same
  way. That host could not boot guests above 2048 MiB in time, which the `install` packet's traps
  record. The preflight on v1.18.2 said `exporter_memory_ok=yes` there with 10386 MiB free: free
  memory was not what failed, so read the memory lines as hints about the helper VMs only.
- **Linux x86_64**: the scripts verified on v1.39.4 and v1.34.0, twice each, on an NVIDIA A10 cloud host, and
  the branched and restored cases on v1.39.4, twice.
- **Windows x86_64**: `references/windows.md`, **re-run on 2026-12-04 against v1.39.0** on
  Windows 11 Home build 10.0.26300 UBR 9974, as on v1.38.3 the same day and v1.38.2 on 2026-12-02: both paths pack and run, through the stub's
  `run --`, `pack run --sidecar` and `machine create --from`, with the marker read back out of a
  `--from-vm` artifact, and `--single-file` too. From v1.18.2 to v1.22.2 every artifact failed
  extracting its first layer with `os error 123`. From v1.38.0 `--output <name>` writes
  `<name>.exe` and `<name>.exe.smolmachine`; before it the stub had no extension unless the output
  was named `<name>.exe`.

**Both hosts run here produce `linux/arm64` artifacts**, so two hosts is two hosts and not two
artifact architectures. The `linux/amd64` side rests on the x86_64 run above.

## Eval prompts, and what they produced

Run 2026-09-11 PT against v1.14.6 from the published release, on macOS 26.6.2 arm64 and Lima
`linux-kvm` (Ubuntu 24.04 aarch64). Output is verbatim.

**1. "Ship this provisioned machine to another host as one file."**

Both hosts, through `pack-machine.sh` then `verify-pack.sh`:

```
source_marker=PACKED_STATE_PRESENT
result=packed

machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)
machine_pack_is_a_vm=ok (Linux)
result=artifacts_good
```

macOS produced a 31572 KB sidecar in 3 s, Linux aarch64 a 31491 KB sidecar in 32 s.

On v1.38.2, 2026-12-03, macOS arm64: the same lines, ending `result=artifacts_good (2 of 2
artifacts)`, with a 33621 KB sidecar packed in 1 s.

On v1.38.3, 2026-12-04, twice: the same lines, with a 33588 KB sidecar packed in 0 and 1 s.

**2. "The artifact runs fine but the thing I installed is not in it."**

That is the failure this packet is shaped against, and the answer is that running proves nothing.
`verify-pack.sh` asserts the marker rather than the boot, and `pack-machine.sh` refuses to export
at all if the marker is not on the source first:

```
result=FAILED the source does not carry the marker, so packing it would produce an empty artifact
```

The image pack is the control: it runs and does not carry the machine's state. State written
under `/workspace` needs `--include-workspace`.

On v1.38.2, 2026-12-03, macOS arm64, `verify-pack.sh --machine ./from-image`, the image pack read
as if it were the machine's, boots and fails on the marker alone:

```
machine_pack_carried_rootfs=FAIL expected=PACKED_STATE_PRESENT actual=cat: can't open '/marker.txt': No such file or directory
machine_pack_is_a_vm=ok (Linux)
result=FAILED
```

The refusal in `pack-machine.sh` was not triggered there; it is read from the script.

On v1.38.3, 2026-12-04, twice: the same three lines.

**3. "`pack create --from-vm` fails with `agent did not become ready within 30 seconds` and says
nothing else."**

On v1.14.6 the preflight of that date was the only place that failure was named:

```
exporter_memory_mib=8192
free_memory_mib=4990
exporter_memory_ok=no
note=free memory is below the exporter's fixed 8192 MiB. If pack create --from-vm fails with
'agent did not become ready within 30 seconds', that is this, and the message will not mention
memory. Packing from an image starts no exporter and is unaffected.
```

On the hosts here the export then **succeeded anyway**, on the Mac reporting 4990 MiB, which is
why that line warns rather than blocks.

That is the v1.14.6 output, when the export helper was fixed at 8192 MiB. From v1.16.2 the
failure names the figure it asked for and `SMOLVM_EXPORT_HELPER_MEMORY_MIB`, and
`exporter_memory_mib` is what the binary will ask for, 4096 or less. The recorded note's last
sentence was never right: `pack create --image` boots its own 8192 MiB VM on every release here.

On v1.38.2, 2026-12-03, macOS arm64, the preflight gave `exporter_memory_mib=4096`,
`exporter_memory_basis=default`, `free_memory_mib=2863`, `exporter_memory_ok=no`, a note for each
of the two VMs and `result=ready`; `pack-machine.sh` then exported in 1 s anyway.

On v1.38.3, 2026-12-04, twice, the preflight gave `exporter_memory_mib=4096` and `result=ready`,
with `free_memory_mib=4864` and then 4746, so `exporter_memory_ok=yes` both times; `pack-machine.sh`
exported in 0 and 1 s.

## Re-verified on v1.39.4, Linux x86_64

Run 2026-12-05 PT against v1.39.4 from the published release, checksum checked, on an
**NVIDIA A10** cloud instance (Ubuntu 22.04.5 x86_64, 30 cores, 222 GiB), twice, each pass from a
fresh isolated `HOME`, with this version's scripts.
Both passes: the preflight said `exporter_memory_mib=4096` and `result=ready`, both artifacts
ran (`artifacts_good`, 2 of 2), the single-file pack carried its marker, and the guest's
`ssh-add -l` listed the forwarded key. Eval prompts 1 to 3, twice: `artifacts_good`; the
source without the marker said `result=FAILED`, as prompt 2 expects; the preflight `ready`. The
branched and restored cases, twice: a running branch was refused with `Stop it first`, and once
stopped its artifact printed `BASE_STATE` and `CHILD_ONLY`; a checkpoint of a machine started
without `--branchable`, restored with `machine create --from` and packed, printed the marker
written before the checkpoint.

## Re-verified on v1.39.0, macOS arm64

Run 2026-12-04 PT against v1.39.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`;
macOS only. Every step: `result=artifacts_good (2 of
2 artifacts)`, `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`, the by-hand `--single-file`
artifact carried the source's marker, and the image artifact's `run --ssh-agent` listed the
throwaway key. The preflight said `exporter_memory_ok=yes` both times (5705 and 5558 MiB free).
Eval prompts 1 to 3, twice: `result=artifacts_good (2 of 2 artifacts)` with a 34284 KB sidecar
packed in 1 s; the image pack read as the machine's gave the same three lines and `result=FAILED`;
and the preflight gave `exporter_memory_mib=4096`, `result=ready` and `exporter_memory_ok=yes`, with
6256 and then 5404 MiB free.

## Re-verified on v1.39.0, Linux aarch64

Run 2026-12-04 PT against v1.39.0 from the published release, checksum checked, on Lima
`linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB, nested on a 16 GiB M4 Mac), twice, each pass from a
fresh isolated `HOME`; Linux only. **Partly.** The preflight said `exporter_memory_mib=4096` and `exporter_memory_ok=yes`, then
`pack-image.sh` and `pack-machine.sh` failed in both passes with `no boot progress for 30 seconds`:
the exporter VM, the image seed helper and the golden machine at the default 5464 MiB, on a host
already short of memory (the readiness trap in `install/references/traps.md`). The by-hand single
file pack of a 1024 MiB machine carried its rootfs (`machine_pack_carried_rootfs=ok`), both
passes. The Linux stamp stays on v1.38.2.
Eval prompt 3 said `result=ready` twice; 1 and 2 failed at the pack as above.

## Re-verified on v1.38.3

Run 2026-12-04 PT against v1.38.3 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`.
On Linux this release ran once, before v1.39.0 replaced it; the Linux runs are in the section above. Every step: `result=artifacts_good
(2 of 2 artifacts)`, `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`, the by-hand
`--single-file` artifact carried the source's marker, and the image artifact's `run --ssh-agent`
listed the throwaway key. The preflight said `exporter_memory_ok=no` (2769 MiB free, 4096 asked) in
the first pass and `yes` (4777 MiB) in the second, and the machine pack succeeded both times.

## Re-verified on v1.38.2

Run 2026-12-02 PT against v1.38.2 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4, 16 GiB), twice, the second time from a fresh `HOME`,
and once on Lima `linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB). On macOS every step:
`result=artifacts_good (2 of 2 artifacts)`, `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`,
the by-hand `--single-file` artifact carried the source's marker, and the image artifact's `run
--ssh-agent` listed the throwaway key. The preflight said `exporter_memory_ok=no` (3213 MiB free,
4096 asked) and the machine pack still succeeded. On Linux every step too, where nothing packed on
this host on v1.34.0: `exporter_memory_ok=yes` (10404 MiB free), `result=artifacts_good (2 of 2
artifacts)` and the throwaway key listed.

## Re-verified on v1.34.0

Run 2026-11-09 PT against v1.34.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.2 arm64 (Apple M4), twice, the second time from a fresh `HOME`, and once
on Lima `linux-kvm` (Ubuntu 24.04 aarch64, 11 GiB). On macOS every step: `result=artifacts_good (2
of 2 artifacts)`, `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`, and the image artifact's
`run --ssh-agent` listed the throwaway key. The preflight said `exporter_memory_ok=no` (3661 MiB
free, 4096 asked) and the machine pack still succeeded. On Linux nothing packed, for the host reason
in "Platform arms": `pack create --image`'s agent VM and the default-size source both missed the 30
s boot.

On Linux x86_64 (Ubuntu 22.04, KVM, an NVIDIA A10 cloud host with 30 cores and 222 GiB), twice on
2026-11-09, each pass from a fresh `HOME`, every step: `exporter_memory_ok=yes`,
`result=artifacts_good (2 of 2 artifacts)`, `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`,
and the image artifact's `run --ssh-agent` listed the throwaway key.

## Re-verified on v1.29.0

Run 2026-10-15 PT against v1.29.0 from the published release, checksum checked, under a fresh
isolated `HOME` on macOS 27.0.1 arm64, the scripts twice, the second time from a fresh `HOME`, and
the checks beyond them once. Linux was not run, so the Linux stamp stays on its earlier release.

The preflight said `image_vm_memory_ok=no` with 4308 MiB free, and the image pack still
succeeded: `pack-image.sh` `result=packed` in 79 s, `stub_understated_kb=10821`. `pack-machine.sh`
gave `result=packed`, and `verify-pack.sh` `machine_pack_carried_rootfs=ok (PACKED_STATE_PRESENT)`
and `result=artifacts_good (2 of 2 artifacts)`. The artifact's `run --ssh-agent` listed a throwaway
key's fingerprint, a run without the flag had `SSH_AUTH_SOCK` empty, and with the host variable
empty the flag stopped with `--ssh-agent: SSH_AUTH_SOCK is not set`.

## Re-verified on v1.22.2

Run 2026-10-03 PT against v1.22.2 from the published release, checksum checked, under an isolated
`HOME` on macOS 27.0.1 arm64, twice, the second time from a fresh `HOME`. On Lima `linux-kvm`
(Ubuntu 24.04 aarch64) on 2026-10-03 guests above 2048 MiB timed out.

macOS: `result=artifacts_good (2 of 2 artifacts)` with `machine_pack_carried_rootfs=ok
(PACKED_STATE_PRESENT)`, the stub understated by 10657 KB, a branched machine's artifact printing
`BASE_STATE` and `CHILD_ONLY`, a checkpoint of a machine started without `--branchable`, and the
artifact's `run --ssh-agent` listing the host key's fingerprint. `SIGINT` and `SIGKILL` to a packed
`run` ended both its processes within 2 s. Docker Hub's anonymous pull limit stopped the first
verify run's image pack with `TOOMANYREQUESTS`; it passed on the re-run. The one-file route by
hand: `pack create --from-vm --single-file` wrote one 62890688-byte file, and `verify-pack.sh
--machine ... --marker-path` gave `image_pack=skipped` and `result=artifacts_good (1 of 2
artifacts)`.

Linux aarch64: not run. A default-size source machine and the image pack's pull VM both need
8192 MiB, and both timed out; the export helper was never reached.

## What was not run

- **Cross-platform rehydration**, except for one pair. An arm64 stub built on macOS was carried
  to x86_64 Windows on 2026-09-11 and **the OS loader refuses it before any smolvm code runs**:
  the stub runs only on the platform it was built on. `smolvm pack run --sidecar` refuses a
  sidecar built on another platform, with `this artifact was built for ... but the current
  platform is ...`. Nothing here ran a sidecar on another host of the same architecture.
- **`pack push`, `pack pull` and `pack inspect` against a registry.** Nothing here touched a
  registry.
- **Windows through these scripts.** `scripts/*.sh` are bash and do not run there; the
  Windows runs issued the CLI by hand. `references/windows.md` has them.
- **The branched and restored sources on Linux aarch64.** The restored source was run on macOS on
  v1.18.2 and the branched one on v1.22.2; both ran on Linux x86_64 on
  v1.39.4.
- **SSH agent forwarding on Linux.** Measured on macOS only.
- **Linux aarch64 on v1.18.2 and v1.22.2**, as above.

## Related packets

- `dev-env` for producing the machine that gets packed, and for the `init`-runs-once semantics
  its provisioning depends on.
- `install` for the boot this assumes, and `teardown` for the wider cleanup.
