# Security Model

smolvm strengthens the guest/host boundary by giving each workload a separate VM and guest kernel. It is not, by itself, a hardened multi-user control plane:

* The `smolvm` CLI and VMM processes run with the permissions of the invoking host user. That user account, the host OS, the hypervisor backend, libkrun, and smolvm are in the trusted computing base.
* Run standalone packs as an unprivileged user. On Linux with per-VM UID isolation enabled, root can inspect a pack but must launch it as a managed machine. Use `smolvm machine create --name app --from app.smolmachine` followed by `smolvm machine start --name app`. Only run packed executables you trust. They contain native host code.
* Host directories passed with `--volume` are intentionally exposed to the guest with the requested access. Do not mount secrets or sensitive paths into an untrusted workload.
* Protected host configuration and log trees remain blocked by default. A trusted local workload may explicitly expose `/etc` or `/var/log` read-only below `/host` with `--allow-system-mounts` (for example, `-v /etc:/host/etc:ro`). Writable system mounts, other protected trees, and HTTP API requests remain blocked.
* `--ssh-agent` does not copy private key material into the guest, but it grants the guest the ability to list the host agent's keys and request signatures while the VM is running. The host forwards only those two requests; adding or removing keys, locking the agent, and extensions are refused before they reach it, so nothing the guest does through the agent outlives the VM.
* `--waypipe` opens a vsock channel from the guest to a host Unix socket that a `waypipe client` reads next to your Wayland compositor. A guest with it enabled can drive that client; enable it only for workloads whose GUI you mean to display.
* `--x11` connects the guest straight to your host X server. X11 isolates clients weakly, so treat a guest with `--x11` as having the whole X server (input, other windows, clipboard); enable it only for trusted GUI workloads, and use X access control (`xhost`) deliberately.
* Run as root on Linux, smolvm gives each VMM its own uid, and that VMM can rewrite its own qcow2 disk headers. smolvm records each backing file it attaches and refuses (`STORAGE_ERROR`) to boot, resume, checkpoint, pause, branch, compact or pack a disk chain that names any other file, or whose disk is a link the machine made; it reads a chain only through descriptors of the files it checked. A VMM cannot reach another machine's image seed or a root-only host file through a backing name.
* That uid also owns the machine's data directory, and the root process (`serve`, or the CLI run as root) treats everything in it as the machine's own input: it never reads, writes, creates, removes or changes the mode or owner of anything there through a link, never blocks on a FIFO there and caps what it reads; it talks to a machine's guest agent and control sockets only when the socket is the directory's own, served by the machine's process; it signals a process named by a file there (a pid file, a RAM guardian's manifest) only when that process runs as the machine's uid; and when a machine's VMM stops, pauses, exits or is deleted, and before its next start, it kills every process left in the machine's scope and, when no other machine shares the uid, every process running as it.
* That VMM also starts without the root process's environment. Of the variables `serve` or the root CLI was started with, it inherits only the settings a boot reads (`SMOLVM_*`, `KRUN_*`, `LD_*`, `XDG_*`, `PATH`, `HOME`, `TMPDIR`, `RUST_LOG`, `RUST_BACKTRACE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `SMOL_NO_HOT_RELOAD`, and the host GPU, video and CUDA drivers' `VIRGL_*`, `VK_*`, `MESA_*`, `LIBGL_*`, `EGL_*`, `__EGL_*`, `__GLX_*`, `__NV_*`, `LIBVA_*`, `CUDA_*` and `NVIDIA_*`) and the host variables its own credential bindings read. A registry `password_env`, `SMOL_CLOUD_TOKEN`, another machine's credential variable and anything else exported to the service are not in a VMM's memory for a guest that escapes into it to find, so do not name a secret with one of those prefixes. Without the uid drop (a non-root user, or `SMOLVM_VM_UID_DROP=off`) the VMM runs as the invoking user and inherits the whole environment.
* Networking is disabled by default. Enabling `--net`, port forwarding, or host services expands the workload's reachable surface.
* In standalone local use, smolvm's state and control endpoints are scoped to the invoking user's environment. For hostile local co-tenants, add host-level account separation and OS confinement around the VMM process. This section does not describe the separate smolmachines cloud control plane or its tenant-isolation guarantees.
* Release archives publish SHA-256 checksums, and the installer stops when the checksum file cannot be downloaded, does not have exactly one entry for the archive, or does not match it. A host with neither `sha256sum` nor `shasum` gets a warning instead of the check. From v1.41.3 the macOS executable and its bundled libraries are signed with a Developer ID certificate and notarized by Apple; `codesign --verify --strict -R=notarized --check-notarization smolvm-bin` checks a download. The archives themselves, and the Linux and Windows binaries in them, are not signed, and releases are not accompanied by provenance attestations.

## Corporate proxy and TLS inspection

`--use-host-proxy` passes the host's `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`
and `NO_PROXY` (on macOS, the system proxy; PAC files are refused) to the
workload and to the image pull. A proxy on `127.0.0.1` is rewritten to the
host's outbound address, so it must also listen on a non-loopback address.
`localhost,127.0.0.1,::1` are always in `NO_PROXY`.

`--trust-host-certs` mounts the host's trusted roots read-only at
`/etc/smolvm-host-trust/ca-bundle.pem` and points `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO` and similar at
it, so a corporate TLS-inspection root works in the image pull and the
workload. `SMOLVM_HOST_CA_BUNDLE` selects another bundle. With `--credential`
the host's roots become the machine's extra CA roots instead, appended to the
credential trust bundle.

`--extra-ca-roots PEM_FILE` trusts CA certificates of your own for one machine:
its guest CA bundle and its credential interceptor, nothing else on the host.
The file is read by the CLI (the API takes PEM text, never a server path) and
stored in the record; a private key in it is refused.

```sh
smolvm machine run --net --use-host-proxy --trust-host-certs --image alpine -- wget -qO- https://example.com
```

Both widen what the machine trusts to what the host trusts; `-e` values still win.

## Unix socket bridges

`--expose-socket GUEST[:HOST]` makes a socket the workload listens on reachable
on the host, at `HOST` or at `<basename>` in `smolvm machine data-dir --name
NAME`. `--mount-socket HOST:GUEST` puts a host socket at `GUEST` in the
machine. Both repeat (up to 64), take absolute guest paths, and are CLI-only.
`docker_socket = true` in a Smolfile is the fixed form for
`/var/run/docker.sock`.

```sh
smolvm machine create --name app --image alpine \
  --mount-socket /run/user/1000/podman/podman.sock:/run/podman.sock \
  --expose-socket /run/app.sock:/tmp/app.sock
```

Any host process that can open an exposed socket reaches the guest service, and
the guest gets whatever authority the mounted host socket carries.

## Machine memory between hosts

`serve start --peer-listen ADDR:PORT` opens a second listener, only for sibling
hosts. It serves one thing: the RAM of a machine that is being copied to another
host, to the one host that was given that copy's key. A client needs a
certificate signed by the serve client CA to connect at all, the key is random,
works once and is never logged, and RAM nobody fetches within a minute is let
go. The listener needs serve TLS and is off without the flag; every checkpoint
then carries its RAM.

## Guest root

Treat root in the guest as untrusted. The VM boundary limits its direct access to the host, while every explicitly forwarded capability, including mounts, network access, ports, and SSH agent access, becomes part of the workload's authority.
