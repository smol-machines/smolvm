# Running untrusted code in a throwaway machine

Run a program you do not trust inside a hardware-isolated microVM, against a repository it must
not modify, with no network unless you grant it, and collect what it produced from a directory you
chose. The host filesystem, the network and your credentials are on the other side of a hypervisor
boundary.

`SKILL.md` is the procedure an agent follows, with the traps that cost the most time.
`scripts/` holds the five scripts it runs.

## Choose the lifecycle first

| Mode | Behaviour | Use it for |
|---|---|---|
| Ephemeral run | creates a machine, runs one command, deletes it | untrusted scripts, CI jobs, one agent turn |
| Persistent machine | keeps disk state across stop and start | debugging a job you need to inspect afterwards |
| Pack | prebuilds dependencies into a portable artifact | the same job repeated on compatible hosts |
| Branch | starts children from a running machine's memory and disk, copy-on-write ([branching](../branching.md)) | many short workers from one warm state |

## The image decides the C library and the tools

Read from each image on v1.23.1 on macOS arm64 with

```bash
smolvm machine run --image <image> -- sh -c 'ldd --version 2>&1 | head -1; for c in apk apt-get python3 pytest; do command -v $c; done'
```

| Image | C library | Package manager | `python3` | `pytest` |
|---|---|---|---|---|
| `alpine` | musl | `apk` | no | no |
| `python:3.12-alpine` | musl | `apk` | yes | no |
| `python:3.12-slim` | glibc 2.41 (Debian) | `apt-get` | yes | no |
| `debian:bookworm-slim` | glibc 2.36 | `apt-get` | no | no |
| `ubuntu:24.04` | glibc 2.39 | `apt-get` | no | no |

None of them has `pytest`. `smolvm machine run --image python:3.12-slim -- pytest` exits 255 with
``executable file `pytest` not found in $PATH``, so a test command installs its runner first, which
needs the network for that step.

## The network is off unless you ask for it

`--net` enables outbound access; without it the guest has none. Where a registry image is pulled
decides whether a run without `--net` can start. When the pull happens **inside the guest**, a run
from a registry image needs `--net` even when the workload itself needs no egress:

```console
$ smolvm machine run --image busybox -- true
Error: agent operation failed: pull image: ... dial udp 1.1.1.1:53: connect: network is unreachable
Hint: networking is disabled. Add --net to enable image pulls:
```

From v1.22.0 a run first builds a shared seed of the image in a helper machine of its own, and the
workload's machine then starts from it with no network: on macOS arm64 on v1.22.2, v1.23.0 and
v1.29.0, `smolvm machine run --image busybox` with no `--net` pulled the image and the workload's
`wget` printed `bad address 'example.com'`. The output above is Linux aarch64 on v1.22.2, where the
helper could not boot and the run fell back to pulling in the guest; on macOS
`SMOLVM_IMAGE_SEEDS=0` stops at the pull with the same hint.

**A persistent machine is where v1.23.0 differs.** Through v1.22.2 `machine create` with a registry
image and no network is refused up front. From v1.23.0
([#1536](https://github.com/smol-machines/smolvm/pull/1536)) it is accepted, and `machine start`
fetches the image on the host and boots it with no network in the guest:

```bash
smolvm machine create --name smolskill-box --image python:3.12-alpine \
    --volume "$PWD/repo:/workspace:ro" --volume "$PWD/out:/out" -- sh -c 'while true; do sleep 3600; done'
smolvm machine start --name smolskill-box
smolvm machine exec --name smolskill-box -- sh -c 'python3 /workspace/calc.py > /out/result.txt'
smolvm machine stop --name smolskill-box
smolvm machine delete --name smolskill-box --force
```

On macOS arm64 on v1.23.0 the start took 1.8 s, `machine ls --json` showed `network` false, and
inside the guest a write to `/workspace` gave `Read-only file system` and a fetch `Try again`. On
Linux aarch64 the start took 12 s and the guest gave the same two refusals.
The machine persists until deleted, so it does not have the throwaway property.

Before v1.23.0, to run a workload with no network at all, fetch the image once with the network on,
then take it away before the run that matters (`references/macos.md`, first choice). The
`--oci-cache` flag serves the same purpose on a host that runs the same image repeatedly, except on
macOS from v1.24.0 to v1.29.0 ([#1819](https://github.com/smol-machines/smolvm/issues/1819), fixed in v1.29.1).

## Grant egress one host at a time

`--allow-host <HOSTNAME>` resolves the name at VM start and permits that name **and its
subdomains**; `--allow-host-pattern <HOSTNAME>` permits the exact name only, and `'*.domain'` the
subdomains without the apex. `--allow-cidr <CIDR>` permits an address range. All three imply
`--net`, and can be combined and used more than once. `--net` alone opens full outbound TCP, UDP and
DNS, and `--outbound-localhost-only` limits egress to `127.0.0.0/8` and `::1`, also implying `--net`.
In a Smolfile, `[network] allow_host_patterns` takes the exact and wildcard forms and `allow_hosts`
the `--allow-host` one. There is no per-host deny-list flag, and `--block-private` denies private
ranges only: a job that needs broad access needs host or fleet controls as well. A name never opens
the host itself: an `--allow-host` answer in loopback, `0.0.0.0/8` or link-local is dropped, and a
name with no other answer (such as `localhost`) is refused by `create` and `run` and skipped with a
warning at `start`, so only `--allow-cidr` or `--outbound-localhost-only` reaches the host's loopback.

From v1.28.1, `--block-private` blocks private, internal and link-local destinations (the LAN,
cloud metadata, CGNAT, the host's loopback) while the public internet stays open, and implies
`--net`. `--allow-private <CIDR>` re-opens one private range under it, such as an internal registry,
and can be used more than once. In a Smolfile they are `[network] block_private = true` and
`allow_private = ["10.20.0.0/16"]`. On macOS arm64 on v1.29.0, a web server on the host's LAN
address was reachable with `--net`, blocked with `--block-private`, and reachable again with
`--allow-private <that address>/32`, while `example.com` stayed reachable throughout.

`--allow-host` and a credential's host do not re-open a private address under `--block-private`: a
name that resolves into a private range stays unreachable until `--allow-private` covers it.
`machine create`, `run` and `start` print a warning that names the host, its addresses and the
`--allow-private` range to add.

`--deny-cidr <CIDR>` refuses a range before anything is allowed, a member of a named network
included. `--allow-udp <CIDR>[:<PORT>[-<END>]]` admits UDP to a range, on every port or only the ones named, such as
`--allow-udp 1.1.1.1:123` for NTP or `--allow-udp 192.0.2.0/24:3478-3480` for a TURN relay; write
an IPv6 range with a prefix or in brackets (`[2001:db8::1]:443`). A machine started with an
external egress interceptor denies every datagram but DNS, and `--allow-udp` is how it reaches a
UDP service anyway. A deny CIDR still wins over it, cloud metadata stays blocked, `--block-private`
keeps private ranges closed unless `--allow-private` re-opens them, and DNS on port 53 keeps its own
path. It implies `--net`, the Smolfile form is `[network] allow_udp`, and `machine update
--allow-udp` / `--remove-allow-udp` change it, live on a machine started with an allow list, as
`--allow-cidr` does. UDP to the machine's gateway reaches a service on the host's loopback, as TCP
does, where the rules leave loopback open: `--deny-cidr 127.0.0.0/8` closes it, and a machine with
an allow list needs a rule for each address, such as `--allow-udp 100.96.0.1:5353 --allow-udp
127.0.0.1:5353` for one port (`100.96.0.1` is the gateway unless `--guest-subnet` moves it). A live removal also stops a connection whose handshake is still in progress:
the policy in force when the handshake completes decides whether it is dialed.

```console
$ smolvm machine run --net --image alpine --allow-host registry.npmjs.org -- \
    wget -q -O /dev/null https://registry.npmjs.org
                                              # allowed
$ smolvm machine run --net --image alpine --allow-host registry.npmjs.org -- \
    wget -q -O /dev/null https://google.com
wget: bad address 'google.com'                # not in the allow list
```

**An allowed host's address admits every site served from it.** `--allow-host` lets the guest
resolve the name and reach the addresses it resolves to, so on a shared CDN edge a guest can send a
different TLS server name or `Host` header to the same address and reach another site
([#2282](https://github.com/smol-machines/smolvm/issues/2282)). `--enforce-sni` closes that: with an
allow-host list, each connection's TLS SNI, or the `Host` header of a plain HTTP request, must name
an allowed host, and one that does not is reset.

```bash
smolvm machine create --name sni-box --image alpine \
    --allow-host registry.npmjs.org --allow-host alpinelinux.org --enforce-sni
smolvm machine start --name sni-box
smolvm machine exec --name sni-box -- apk add -q curl
smolvm machine exec --name sni-box -- sh -c '
  ip=$(getent ahostsv4 registry.npmjs.org | head -1 | cut -d" " -f1)
  curl -s -o /dev/null -w "%{http_code}\n" --resolve registry.npmjs.org:443:$ip https://registry.npmjs.org/
  curl -s -o /dev/null -w "%{http_code}\n" --resolve example.com:443:$ip https://example.com/'
smolvm machine egress-events --name sni-box
```

On Linux x86_64 on 2026-12-05, with a build of this change, the first request returned `200` and the
second `000` (curl exit 35, `Connection reset by peer`), and `egress-events` listed `connect
104.16.5.34:443 (server name example.com)`. The same second request returned `200` on a machine
created without `--enforce-sni`. The `--allow-host alpinelinux.org` (the
host and its subdomains, which covers the package mirror) and the `getent ahostsv4` in the example
are not decoration: `references/traps.md` covers what fails without them.

It fails closed, so a connection that names no host (SSH, a ClientHello with no SNI) is refused too,
and an `--allow-cidr` entry is not an exemption, because `--allow-host` stores the addresses it
resolves a host to as allow-cidr entries. A flow a TCP egress rule admits is exempt, which is how
`--allow-private` re-opens a range, as is smolvm's own host service. UDP carries no name a relay can
read (a QUIC server name is encrypted), so with the flag UDP to the allow list is dropped unless an
`--allow-udp` rule admits it, and HTTP/3 clients fall back to TCP. The flag needs `--allow-host`
or `--allow-host-pattern` and is refused without one. In a Smolfile it is `[network] enforce_sni =
true`. `machine run --from` does not take it. What it cannot see is in `references/traps.md`.

A guest that runs Tailscale or another carrier NAT VPN claims `100.64.0.0/10`, which contains the
link a grant puts it on, `100.96.0.0/30`, and loses its gateway and resolver. `--guest-subnet
10.200.0.0/30` moves the link: the gateway and resolver take `.1` and the guest `.2`, on virtio-net.
It implies `--net`, so it is a grant in its own right. Over the API it is `guestSubnet` on create,
and it cannot be combined with `--network`, since a named network assigns member addresses itself.

`--allow-host-loopback` is a separate grant, off by default, that lets the guest reach services on
the host's own loopback. Leave it off for untrusted code: it is what stands between an isolated
run and your local database, your Docker socket and your debuggers. Cloud metadata stays blocked
either way.

## Publishing ports

`-p HOST:GUEST` forwards a host TCP port to the machine. The server inside must listen on
`0.0.0.0`, not `127.0.0.1`: a server bound only to the guest's loopback is unreachable from the
host, and connections are reset. `machine status` shows each published port's listening state.
Publishing a port gives no outbound access: without `--net` or an allow list the machine serves
inbound connections only.

`-p HOST:GUEST/udp` forwards a UDP port, for game servers, voice and other datagram services.
Each remote client gets its own session: the guest sees it as a distinct gateway address and
port, and its replies reach that client from the published host port. A session ends after two
minutes of silence. Datagrams up to 1472 bytes pass; larger ones are dropped, since the gateway
does not fragment. TCP and UDP may publish the same host port number. A branch gets fresh host
ports for its source's UDP forwards and prints them; `--port` on a branch pins TCP ports only.

### Ports that appear on their own (`--auto-ports`)

`--auto-ports` on `machine run` or `machine create` (Smolfile `auto_ports = true`, or
`machine update --auto-ports` on a stopped machine) publishes every TCP port a process in the
machine listens on, while it listens, with no `-p`:

```bash
smolvm machine create --name dev --net --auto-ports
smolvm machine start --name dev
smolvm machine exec --name dev -- sh -c 'python3 -m http.server 8000 &'
curl http://127.0.0.1:8000/        # appears within about a second
smolvm machine status --name dev   # port 8000 -> 8000: auto
```

The guest agent checks for listening TCP ports once a second. With `--docker-socket`,
it also checks when Docker starts a container or reports that one has exited.
When the set changes, the host publishes guest port `P` at
`127.0.0.1:P` and `[::1]:P` and closes it when the guest stops listening or the machine stops.
It reaches the server at the guest's loopback, so a server bound to `127.0.0.1` inside works as
well as one bound to `0.0.0.0`; one bound to a single other address (a container bridge) does
not. It works the same on TSI and virtio-net. The rules are predictable rather than clever:

- The host port is the guest port. If something on the host already has it, another machine
  included, the port is skipped with one warning, and retried on the next change; no other port
  is chosen. `machine status` and `machine ls --json` (`auto_ports.skipped`) say why.
- Ports below 1024 are not published automatically (macOS binds them only on the wildcard
  address); publish those with `-p`. `--auto-ports-exclude PORT` (Smolfile
  `auto_ports_exclude = [5432]`) leaves a port out, and a guest port already published with `-p`
  stays with that mapping.
- Only loopback: auto ports never listen on another host address, and stay off where
  `SMOLVM_PUBLISH_ADDR` widens published ports.
- At most 1024 at once. Each one takes a port the host could otherwise connect out from, and the
  guest decides how many it listens on. Past the limit the lowest-numbered ports are published and
  the rest wait for one to close; `machine status` and `machine ls --json`
  (`auto_ports.over_limit`) count them. Publish a port that must not wait with `-p`.
- Off by default, and only for machines the local CLI starts: `smolvm serve` and the SDK runtime
  start a machine without them, and a branch does not inherit them while it runs.

Every server in the guest's own network namespace is seen: dev servers, image workloads (their
container shares the guest's network), and `docker run -p` inside the machine, whose userland
proxy listens there. A server in a network namespace of its own is not, and neither is a port
Docker publishes only with iptables (`"userland-proxy": false`). The guest agent must be from a
release with auto ports; an older one reports nothing.

## Mounts are authority

A mount deliberately exposes a host directory to guest code, as the
[security model](../security-model.md) says of every forwarded capability. Mount the repository
read-only and give generated output its own writable directory, so a test that writes into its
source tree fails loudly instead of editing yours.

Never mount `/`, `$HOME` or `~/.ssh` into a machine running untrusted code. Read-only does not
protect a secret: on v1.23.1 a guest given `-v "$HOME/.ssh:/mnt/ssh:ro"` listed the key files and
printed `-----BEGIN OPENSSH PRIVATE KEY-----` from the private one (a dummy key in a scratch
`HOME`).

Leave `--ssh-agent` off unless the work needs your SSH identity. The key stays on the host, but any
process in the guest can ask the agent to sign with it: with a dummy key loaded,
`smolvm machine run --net --ssh-agent --image alpine -- sh -c 'apk add -q openssh-client && ssh-add -l'`
listed its fingerprint from inside the guest.

## Stopping a run

From v1.20.2 interrupting the CLI ends its VM, and the packet's `run.sh` forwards Ctrl-C and
`SIGTERM` to the CLI it runs in the background. A script that backgrounds the CLI without
forwarding, or the CLI of a cached run on an older release, can leave the VM alive with its
workload still running; the packet's `scripts/cleanup.sh --cancel` is the cancel there. `SKILL.md`
and `references/traps.md` carry the measurements and what each host does.

## Platforms

The offline shape this packet is built on works on macOS from v1.20.2 through v1.23.7 and again
from v1.29.1. From v1.24.0 to v1.29.0 no `--oci-cache` run boots on macOS
([#1819](https://github.com/smol-machines/smolvm/issues/1819)); before v1.20.2 `references/macos.md`
gives a route that does and says what it costs. On Windows
the bake never completes, so the offline shape is unavailable there for a different reason:
`references/windows.md`.
