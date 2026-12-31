<p align="center">
  <img src="assets/logo.png" alt="smol machines" width="80">
</p>

<p align="center">
  <a href="https://discord.gg/E5r8rEWY9J"><img src="https://img.shields.io/badge/Discord-Join-5865F2?logo=discord&logoColor=white" alt="Discord"></a>
  <a href="https://github.com/smol-machines/smolvm/releases"><img src="https://img.shields.io/github/v/release/smol-machines/smolvm?label=Release" alt="Release"></a>
  <a href="https://github.com/smol-machines/smolvm/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <a href="https://www.npmjs.com/package/smolmachines"><img src="https://img.shields.io/npm/v/smolmachines?label=npm&logo=npm" alt="npm"></a>
  <a href="https://pypi.org/project/smolmachines/"><img src="https://img.shields.io/pypi/v/smolmachines?label=PyPI&logo=pypi&logoColor=white" alt="PyPI"></a>
  <a href="https://crates.io/crates/smolmachines"><img src="https://img.shields.io/crates/v/smolmachines?label=crates.io&logo=rust" alt="crates.io"></a>
</p>

<p align="center">
  <sub><b>English</b> · <a href="docs/readme/README.zh-CN.md">中文</a> · <a href="docs/readme/README.ja.md">日本語</a> · <a href="docs/readme/README.ko.md">한국어</a> · <a href="docs/readme/README.ru.md">Русский</a> · <a href="docs/readme/README.es.md">Español</a> · <a href="docs/readme/README.de.md">Deutsch</a></sub>
</p>

smolvm
======

**Branchable microVMs for AI agents.**
Embed lightweight virtual machines into your software, portable dev environments, and local sandboxing.

Install
-------

```bash
brew install smol-machines/tap/smolvm                  # macOS (Homebrew)
curl -sSL https://smolmachines.com/install.sh | bash   # macOS + Linux
```

Windows: unzip the `windows-x86_64` [release](https://github.com/smol-machines/smolvm/releases) and run `smolvm.exe` (needs the [Windows Hypervisor Platform](https://learn.microsoft.com/en-us/virtualization/api/)). Coding agents: run `smolvm --help` after installing to discover every command.

The documentation for humans and agents is in [`docs/`](docs/README.md), one folder per task: a `README.md` with the facts and a `SKILL.md` an agent can follow, with its scripts, beside the reference page for each feature.

Quick Start
-----------

```bash
smolvm machine run --net --image alpine -- uname -a          # one-off VM, removed on exit
smolvm machine run --net -it --image alpine -- /bin/sh       # interactive shell
```

Local
-----

Real VMs with their own kernel, free on your laptop or your own servers. They boot in under a second, and on macOS and Linux memory is elastic, so the host only commits what the guest uses. Machines persist across restarts, and any OCI image works, including ones you build locally.

```bash
smolvm machine create --net --name dev && smolvm machine start --name dev
smolvm machine exec --name dev -- apk add git
docker save myapp | smolvm machine run --image - -- ./app    # local image, no registry
```

Mount an S3, R2 or MinIO bucket with `-v s3://bucket/prefix:/data`, see [volumes](docs/volumes.md).

Show guest GUI apps on the host desktop with `--waypipe` or `--x11`, see [GUI forwarding](docs/gui-forwarding.md).

Declare a machine in a [Smolfile](docs/smolfile.md): image, resources, ports, mounts and network policy in one checked-in file.

Start it with `--auto-ports` and every TCP port a process inside listens on appears on `127.0.0.1` at the same number while it listens, so dev servers, `docker compose` and Testcontainers inside the machine need no `-p`, see [publishing ports](docs/throwaway-machine/README.md#ports-that-appear-on-their-own---auto-ports).

Embeddable
----------

Drive machines from your own code with one `Machine` API. The SDKs run in your process with no daemon, locally or on [smol cloud](https://smolmachines.com).

```bash
npm install smolmachines     # Node / TypeScript
pip install smolmachines     # Python
cargo add smolmachines       # Rust
go get github.com/smol-machines/smol/sdk/go   # Go
```

```ts
import { Machine } from 'smolmachines';

const m = await Machine.create({ image: 'python:3.12-alpine', network: true });
const r = await m.exec(['python3', '-c', 'print(2 ** 10)']);
console.log(r.stdout); // 1024
await m.delete();
```

Source and docs: [smol-machines/smol](https://github.com/smol-machines/smol) · [smolmachines.com/docs/sdk](https://smolmachines.com/docs/sdk)

Branchable
----------

Save a running machine mid-execution, rewind it, or branch it into copies that keep running from the same point. Checkpoints capture RAM, CPU state and disks; branches are copy-on-write children of a live machine.

```bash
smolvm machine create --net --name agent --image alpine
smolvm machine start --name agent --branchable
smolvm machine branch --from agent --name try-1                   # live copy-on-write child
smolvm machine checkpoint --name agent -o agent.checkpoint        # save it, processes and all
smolvm machine create --name agent2 --from agent.checkpoint       # resume later or elsewhere
```

Rewind to an earlier generation with `--from <checkpoint> --at '~N'` (see `machine checkpoint-log`), and stop without losing execution with [pause and resume](docs/pause-resume.md). A checkpoint taken on an arm64 Mac resumes on arm64 Linux, see [Moving a running machine from a Mac to Linux](docs/mac-to-linux.md). More in [Branching](docs/branching.md) and [incremental checkpoints](docs/incremental-checkpoints.md).

Portable
--------

Pack a machine, however you set it up, into a single `.smolmachine` file. Push it to any OCI registry, or run it as a self-contained executable that boots in under 200 ms with nothing to install.

```bash
smolvm machine stop --name dev && smolvm pack create --from-vm dev -o dev
smolvm pack push --file dev.smolmachine ghcr.io/you/dev:v1
smolvm pack create --image python:3.12-alpine -o ./python312
./python312 run -- python3 --version
```

Checkpoints are portable too: restore one on another host or on smol cloud.

Safe
----

Each workload gets a hardware-isolated VM with its own kernel. Networking is off by default, egress can be limited to named hosts, and code can use a credential without ever reading it.

Safety is a shared responsibility. smolvm provides the boundary: a separate VM and kernel for every workload, with nothing reaching the host unless you allow it. You decide what crosses that boundary. Every folder you mount, port you open, host you allow, and secret or SSH agent you forward becomes something the workload can use, so give an untrusted workload only what it needs.

```bash
smolvm machine run --net --image alpine --allow-host registry.npmjs.org -- wget -qO- https://google.com   # blocked
smolvm machine run --net --image alpine --allow-host-pattern registry.npmjs.org -- wget -qO- https://registry.npmjs.org   # exact host only
NOTION_API_KEY=secret_… smolvm machine run --net --image alpine \
  --credential notion=NOTION_API_KEY@api.notion.com -- sh -c 'echo $NOTION_API_KEY'   # a placeholder
```

See [credential substitution](docs/credential-substitution.md) and the [security model](docs/security-model.md).
Use `--allow-host-pattern '*.example.com'` to allow subdomains only; `--allow-host example.com` allows the apex and
its subdomains. `smolvm machine update` adds (`--allow-host`, `--allow-host-pattern`, `--allow-cidr`) and removes
(`--remove-allow-host`, a host or pattern as it was added; `--remove-allow-cidr`) entries, also on a running machine
started with an allow list: a grant applies to the next connection or lookup, and a removed host's learned addresses go with it.
On a stopped machine, `--allow-private`, `--remove-allow-private` and `--reset-allow-private` change the private ranges
reopened under `--block-private` (for example a database endpoint whose private address moved) without recreating it.

How It Works
------------

Each workload runs in a hardware-virtualized VM with its own guest kernel on [Hypervisor.framework](https://developer.apple.com/documentation/hypervisor) (macOS), KVM (Linux), or the [Windows Hypervisor Platform](https://learn.microsoft.com/en-us/virtualization/api/) (Windows). [libkrun](https://github.com/containers/libkrun) is the VMM and [libkrunfw](https://github.com/smol-machines/libkrunfw) supplies the guest kernel. Images use the [OCI](https://opencontainers.org/) format, so anything on Docker Hub, ghcr.io or another registry boots as a microVM, with no Docker daemon.

Defaults: 4 vCPUs, and half the host's RAM up to 8 GiB. Idle vCPUs sleep in the hypervisor, and on macOS and Linux memory is elastic via virtio balloon, so over-provisioning costs almost nothing. On Windows a running machine reserves its full `--mem` against the commit limit (RAM plus page file) for as long as it runs, so budget that much commit for each one. The RAM it keeps resident drops once it sits idle, as idle reclaim hands much of it back within a few minutes. A machine started with `--branchable` backs its RAM with a file and reserves almost no commit. Override with `--cpus` and `--mem`.

Comparison
----------

|                     | smolvm | Containers | Colima | QEMU | Firecracker | Kata |
|---------------------|--------|------------|--------|------|-------------|------|
| Workload boundary   | VM + guest kernel | Namespace + shared kernel | Namespace inside shared VM | VM + guest kernel | VM + guest kernel | VM per container |
| Boot time           | <200ms to agent ready | ~100ms | ~seconds | ~15-30s | <125ms | ~500ms |
| Architecture        | Library (libkrun) | Daemon | Daemon (in VM) | Process | Process | Runtime stack |
| Per-workload VMs    | Yes | No | No (shared) | Yes | Yes | Yes |
| macOS native        | Yes | Via Docker VM | Yes (krunkit) | Yes | No | No |
| Embeddable SDK      | Yes | No | No | No | No | No |
| Portable artifacts  | `.smolmachine` | Images (need daemon) | No | No | No | No |

Platform Support
----------------

| Host | Guest | Requirements |
|------|-------|-------------|
| macOS Apple Silicon | arm64 Linux | macOS 11+ |
| macOS Intel | x86_64 Linux | no release build published; untested |
| Linux x86_64 | x86_64 Linux | KVM (`/dev/kvm`) |
| Linux aarch64 | aarch64 Linux | KVM (`/dev/kvm`) |
| Windows x86_64 | x86_64 Linux | Windows Hypervisor Platform (WHP) enabled |

Windows supports portable checkpoints, pause/resume, and branches with `--freeze-source`. Vulkan `--gpu` is unavailable there, and `--cuda` works; see [known limitations](docs/limitations.md).

More
----

* [Kubernetes](docs/kubernetes.md): run pods as microVMs through a `RuntimeClass`.
* [GPU and CUDA](docs/gpu.md): Vulkan via virtio-gpu / Venus, and CUDA API remoting.
* [Named networks](docs/named-networks.md): machines that reach each other by IP.
* [Nested virtualization](docs/nested-virtualization.md): run KVM, smolvm or QEMU inside a machine.
* [Browser display](docs/browser-display.md): a machine's desktop in the browser, with keyboard and mouse.
* [Examples](examples/): python, node, local-llm, headless-browser, gpu-chrome, desktop, doom, openclaw, amp-orbs.
* [Development](docs/DEVELOPMENT.md) · User docs at [smolmachines.com/docs](https://smolmachines.com/docs/), written in [smol-machines/docs](https://github.com/smol-machines/docs) (corrections welcome there; runtime bugs stay here).

smolvm is the open-source runtime behind [smol machines](https://smolmachines.com), and is not affiliated with other projects named SmolVM.

[Apache-2.0](LICENSE) · made by [@binsquare](https://github.com/BinSquare) · [twitter](https://x.com/binsquares) · [github](https://github.com/smol-machines/smolvm)
