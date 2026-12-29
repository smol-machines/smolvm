# Local API traps

## Upload files only after the workload container is running

**This is the one ordering rule in this packet, and it applies on every platform.**

A file uploaded before the workload container is up is written into the agent's own namespace.
Once the container starts, reads resolve **inside the container**, and for a path the container
mounts over, the earlier file is no longer in the view being read. `/tmp` is exactly such a path:
the container mounts its own `/tmp` over the image's, which masks whatever was seeded underneath.

Both directions pick a namespace per request. `handle_file_write` and
`handle_streaming_file_read` each switch on `nsfile::GuestNs::for_workload()`
(`crates/smolvm-agent/src/main.rs` at v1.14.2), writing and reading inside the workload container
when one is running and in the agent's namespace otherwise. The source's own comment claims the
pre-container write is safe, "seeding it before the container starts is exactly how the file
becomes visible once it does". **That holds for overlay paths and not for paths the container
mounts over.**

Reproduced on Ubuntu 24.04 aarch64 on 2026-09-07, PUT immediately after `POST /start`:

```
PUT  files/tmp%2Fr1.txt   ->  200 {"path":"/tmp/r1.txt","size":6}
GET  files/tmp%2Fr1.txt   ->  500 failed to canonicalize target /tmp/r1.txt: No such file or directory
GET  again after 30 s     ->  500 failed to read /tmp/r1.txt in the workload container: ...
```

The upload reported success, with the resolved path and the byte count, for a file that was never
readable. The two different error texts are the two namespaces: before the container it cannot
canonicalize the path at all, after it the read happens inside the container and misses.

**It is timing dependent, which makes it worse rather than better.** The same sequence on macOS
arm64, and on Linux with a long-lived `cmd` in the create body, returned `ROUND1` both immediately
and after 30 s. A run that happens to work proves nothing about the next one.

**Measured again on v1.18.2, 2026-09-24**, after it had not reproduced on v1.16.1: on Lima
`linux-kvm` (Ubuntu 24.04 aarch64) the same PUT returned the same 200, the immediate GET the same
`failed to canonicalize target /tmp/r1.txt`, and the GET 20 s later the same `failed to read
/tmp/r1.txt in the workload container`. macOS arm64 read `ROUND1` both times. On v1.22.2 it did
not reproduce, 0 of 3 on each host.

**So:** wait for a successful `exec` before uploading anything, which is what
`scripts/lifecycle-check.sh` does, or upload to a path on the overlay such as `/root` rather than
one the container mounts over.

## A failing guest command is still HTTP 200

Check `exitCode` in the body. `scripts/lifecycle-check.sh` deliberately runs `sh -c 'exit 3'` and
asserts `exitCode == 3`, so the assertion that catches this is itself tested.

## Stopping the server leaves its machines running

On shutdown it prints `Shutting down server (VMs continue running)...`, and that is the only
notice you get, in a line you will miss if stderr is redirected. **Delete machines before stopping
the server**, or they keep running after it. `scripts/cleanup.sh` does them in that order.

## `serve start` also reclaims stale VM directories

On startup it printed `Reclaimed 2 dangling VM data dir(es)`, which is what clears the small
leftover directories a crashed or force-killed run leaves in the cache. Worth knowing before
reporting those as a leak.

## The default listen address is derived, not hard-coded

On Linux it is `smolvm.sock` under `XDG_RUNTIME_DIR` when that is set
(`unix:///run/user/<uid>/smolvm.sock`) and `/tmp/smolvm.sock` otherwise; macOS always gets
`/tmp/smolvm.sock`, and Windows `127.0.0.1:8080`. The help prints the value for the user who ran it.

A root server on Linux without `XDG_RUNTIME_DIR` gets `/run/smolvm/smolvm.sock` instead: it runs
each VMM under its own uid, every VMM may write in `/tmp`, and machines outlive the server, so a
socket there could be taken over by a compromised VMM while the server is restarted
(`SMOLVM_VM_UID_DROP=off` keeps `/tmp`). For the same reason, give such a server no `--listen`
path in `/tmp` or in any other directory its machines can write; it starts with a warning on a
socket in a world-writable directory.

## `serve openapi` writes to stdout by default

Pass `-o`, or you will paste a 150 KB spec into your terminal. On Windows it writes its
confirmation to stderr, which PowerShell renders as an error record even though the file is
written and the exit code is 0.

## A plain server has no authentication of any kind

`serve start` exposes create, exec and file routes, and started plainly it has no TLS, token or
auth. Loopback TCP is reachable by other local users. A Unix socket is the safer default: smolvm
binds it in a private temporary directory, sets mode `0600`, then publishes it at the requested
path before accepting connections. Run the server and its API clients as the same user.

**A network address needs mutual TLS or an explicit opt-in.** A `--listen` that is not loopback
(`0.0.0.0`, `::`, a LAN or public IP, or one IPv4-mapped as `::ffff:a.b.c.d`) is refused before
anything binds: `refusing to serve the API on 0.0.0.0:9000 without authentication`. Set the three
`SMOLVM_SERVE_TLS_*` variables below, or pass `--insecure-no-auth` to serve it unauthenticated
anyway, which prints a warning at every start. Before the refusal existed, `0.0.0.0` only warned
and served the full API to the network. `127.0.0.0/8`, `::1` and `::ffff:127.0.0.1` are loopback.

**Web pages are refused unless their origin is allowed.** A request a browser sends for a page
is served only when its `Origin` is a `--cors-origin` (default `http://localhost` and
`http://127.0.0.1` on ports 8080 and 3000) or the server's own docs page; others get 403. On a
loopback `--listen`, a `Host` other than `localhost`, an IP address or a `--cors-origin` host is
refused as well, so a client that reaches it by a DNS name (`host.docker.internal`, a proxy that
forwards `Host`) needs `--cors-origin http://NAME:PORT`. curl and the SDKs send neither header and
are unaffected.

**Mutual TLS is configured from the environment, not by a flag.** With `SMOLVM_SERVE_TLS_CERT`,
`SMOLVM_SERVE_TLS_KEY` and `SMOLVM_SERVE_TLS_CLIENT_CA` set, measured on macOS arm64 on v1.22.2: a
client with no certificate was refused during the handshake, one signed by the client CA got
`{"status":"ok","version":"1.22.2",...}` from `/health`, and with `--mtls-client-cn` set to another
name the same certificate was refused. The server warns that without `--mtls-client-cn` any
certificate the CA signed has full access. **It also opens a plain listener beside the TLS one**,
`smolvm local API (loopback, plain) on http://127.0.0.1:<port + 1>` (`SMOLVM_SERVE_LOCAL_ADDR` moves
it, to a loopback address only). It has no authentication and answers only `/health`, `/readyz`,
`/capacity`, `/metrics` and `/inflight`; the machine, exec and file routes are on the TLS port. Only
`/health` was requested here.

## Local image archives can be OCI layouts

`POST /api/v1/machines` accepts a server-local `image` path to a `docker save` archive, an OCI
layout tar (optionally gzipped) or an unpacked rootfs directory. For an OCI archive without Docker's
`manifest.json`, the guest streams a small compatibility manifest into its image flattener; the
input archive is unchanged. Choose an archive containing a Linux image for the guest's architecture.

**From v1.27.1 the server takes a local path only under `serve start --local-image-dir <DIR>`.**
Measured on macOS arm64 on v1.27.3, each a `400`: without the flag a create naming a path answers
``local images are disabled on this server; start `smolvm serve` with --local-image-dir ...``; with
it, a path that does not resolve inside the directory, symlinks followed, answers `local image
'<path>' is outside this server's local image directory`; and `"image":"-"` answers `image '-'
requires CLI stdin`, with or without the flag.

## Only one server per host, unless you move its rollout port

Every `serve start` binds `127.0.0.1:10081` for the branch-pool rollout routes, whatever `--listen`
says, so a second server on the same host exits at once:

```
Error: config operation failed: bind guest rollout ingress: 127.0.0.1:10081: Address already in use (os error 48)
```

Measured on macOS arm64 on v1.22.2 with another server already holding the port. With
`SMOLVM_GUEST_ROLLOUT_HOST_PORT=10091` the second server started and answered on `/health`. From
v1.28.2 the same setting is the `--guest-rollout-port` flag; the variable still works.

## Field names, versions and error bodies

Those have their own page: `references/api-fields.md`. The short version is that unknown fields
are refused with `422` from v1.22.2 and were accepted with 200 and ignored before it, `network`
and `memoryMb` are not `net` and `memory`, and the version in the exported spec is not the
binary's.

## Corrections

- **2026-10-15, v1.29.0 run.** No v1.28.2 was released: `--guest-rollout-port` first ships in
  v1.29.0. With it, a second `serve start --listen 127.0.0.1:8898 --guest-rollout-port 10091`
  answered `/health` while the first held 10081; without it the second failed with
  `bind guest rollout ingress: 127.0.0.1:10081: Address already in use (os error 48)`.
