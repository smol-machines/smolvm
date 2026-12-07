# Deploying smolvm as a Kubernetes runtime

smolvm is a **containerd shim v2** CRI runtime (`io.containerd.smolvm.v2`): every
pod sandbox boots as its own microVM (the Kata/Firecracker model), so workloads
get hardware-level isolation instead of a shared kernel.

## Conformance status

`critest` (cri-tools v1.37.0) on containerd 2.4.3, with a bridge CNI network
that has the `portmap` plugin: **98 Passed / 6 Failed / 38 Skipped** of 142.

The 6 failures are tests a runtime with its own kernel does not pass:

| failing test(s) | why a microVM can't pass it |
| --- | --- |
| `HostNetwork`, `HostIpc`, `portforward in host network` | a microVM has its own kernel — it cannot share the host's network / IPC namespace. |
| mount propagation `rprivate` / `rshared` / `rslave` | a volume is copied into the VM, so a mount made on one side after the container started is not seen on the other. |

These are intentional isolation trade-offs, not defects.

## Quick start (k3s)

```sh
# 1. install the runtime into k3s (re-runnable, version-robust)
sudo deploy/k3s/install-smolvm-k3s.sh

# 2. prove it end-to-end (deploy a pod as a microVM, check logs + exec)
sudo deploy/k3s/e2e-test.sh

# to unwire it again (leaves the payload in place)
sudo deploy/k3s/uninstall-smolvm-k3s.sh
```

**Re-run the installer after a k3s upgrade.** k3s keeps its bundled binaries in a
content-addressed directory that `data/current` repoints to on every upgrade, so
a shim symlinked into it is orphaned. The installer also pins the shim's
directory on k3s's `PATH`, which is upgrade-durable, but re-running is the
reliable fix if pods stop scheduling after an upgrade.

`install-smolvm-k3s.sh` is safe to re-run: it backs up and appends to an existing
`config.toml.tmpl` rather than overwriting it (that file is where registry
mirrors and private-registry auth live), and leaves k3s's enable/disable state
alone. It wires the shim into k3s's embedded containerd by reading
k3s's *generated* config to find the exact CRI plugin path, exports the shim's
runtime env to k3s, drops the shim onto containerd's PATH, writes a
`config.toml.tmpl`, registers the `smolvm` RuntimeClass, and labels nodes.

## Manifests

- [`kubernetes/runtimeclass.yaml`](kubernetes/runtimeclass.yaml) — the `smolvm` RuntimeClass.
- [`kubernetes/example-pod.yaml`](kubernetes/example-pod.yaml) — a smoke pod (`runtimeClassName: smolvm`).

## Prerequisites

The smolvm runtime payload must be installed on each node under
`$SMOLVM_DATA_DIR` (default `/var/lib/smolvm`): the musl `agent-rootfs`, the
`smolvm-vmm` boot helper, `lib/` (libkrun), and the `containerd-shim-smolvm-v2`
binary on `PATH`. A Linux host with KVM (`/dev/kvm`) is required, and
containerd 2.1 through 2.4.
