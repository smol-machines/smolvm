# Kubernetes

smolvm ships a **containerd shim v2**, so Kubernetes runs a pod as its own microVM
through a `RuntimeClass`, the same integration point Kata uses. The Linux release
carries the shim and the manifests; there is nothing to build.

On each node that should run microVM pods (requires KVM):

```bash
# 1. install the shim + runtime artifacts, then apply the containerd config it prints
sudo ./kubernetes/install-k8s-runtime.sh
sudo systemctl restart containerd

# 2. label the node so the RuntimeClass will schedule to it
kubectl label node <node> smolvm-runtime=true
```

Then register the class and run a pod:

```bash
kubectl apply -f kubernetes/runtimeclass.yaml
kubectl apply -f kubernetes/example-pod.yaml
kubectl logs smolvm-hello    # prints the guest's own kernel, so it is a real VM
```

Any pod opts in with `runtimeClassName: smolvm`.

The shim runs under containerd 2.1 through 2.4. From 2.3 on containerd starts a
shim with a different handshake; a shim from smolvm 1.40.3 or earlier fails
there with `Protobuf(Error(WireError(IncorrectTag(46))))`.

## Pod size

The VM is sized when the pod starts, from the pod's limits:

- **Memory:** the sum of the containers' memory limits plus 256 MiB for the
  guest's kernel and agent, and never under 1 GiB. The host gives the guest
  memory only as the guest touches it, so a large limit costs nothing idle.
- **CPUs:** the CPU limit rounded up, at least 2 and at most 16 or the node's
  CPU count.

A pod in which any container has no memory limit has no pod limit either, so
its VM gets 1 GiB; the same holds for CPUs and the default of 2. Set limits on
every container of a pod that needs more. The size is fixed for the pod's life:
resizing a running pod's limits does not resize its VM.

## Pod network

The VM takes the pod's CNI IP and MAC: the shim opens a tap in the pod's network
namespace and redirects it against the CNI interface with `tc`, so the guest sits
on the pod network at L2. The shim checks every frame the guest sends and drops:

- a frame whose source MAC is not the pod's, an IPv4 packet whose source is not
  the pod IP, and ARP whose sender MAC or IP is not the pod's, so a guest cannot
  take over another pod's MAC on the node's bridge or its IP in a neighbour's
  ARP cache;
- anything to cloud metadata (`169.254.169.0/24`, `169.254.170.0/24`,
  `100.100.100.200`), over any protocol and in every fragment. Other link-local
  addresses, such as NodeLocal DNSCache's `169.254.20.10`, stay reachable;
- IPv6, VLAN-tagged frames and every EtherType but IPv4 and ARP; IPv4 source
  routes; IP-in-IP, GRE and other tunnel protocols; headers that do not parse.

The guest's interface takes the MTU the CNI gave the pod's, so an overlay
network's smaller MTU holds inside the VM too. A pod network whose namespace
has no default route gives the guest none: it reaches its own subnet only.

The pod is IPv4-only inside the VM. Frames toward the guest pass unchanged. No
smolvm egress policy runs on the pod network, so a machine with one
(`--allow-cidr`, `--allow-host`, `--deny-cidr`, `--block-private`) is refused
there rather than started without it: use a Kubernetes NetworkPolicy.

## Shim child-process ownership

The embedded engine waits for foreground helpers such as `cp`, `chmod` and
image-extraction tools through their own `Child` handles. The shim configures
containerd-shim without its process-wide reaper: an independent `waitpid(-1)`
can otherwise consume a helper's exit first and make its real owner report
`ECHILD` (`No child processes`), even after a successful copy.

Detached VM boot processes remain registered with the engine's per-PID reaper.
The shim sweeps that registry in the background, preserving exit status even
when no client performs a liveness query. It does not become a subreaper for
unregistered grandchildren; their supervising ancestor remains responsible.
Guest task exits still use the existing guest event/watch path.

The Linux regression uses the real containerd-shim bootstrap and SIGCHLD loop in
separate fixture processes. It demonstrates the old competing wait and checks
helper results, cancellation signals, copies, detached VM exits and orphan
ownership without requiring KVM or a containerd daemon:

```bash
cargo test --locked -p smolvm-shim
```
