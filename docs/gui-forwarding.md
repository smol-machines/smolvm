# GUI forwarding

Two machine flags put guest GUI apps on the host desktop. Both ride vsock, like
`--cuda`, so forwarding itself needs no networking.

## Wayland: `--waypipe`

`--waypipe` bridges a guest [waypipe](https://gitlab.freedesktop.org/mstoeckl/waypipe)
vsock port to a host Unix socket in the machine's data directory. The guest
agent runs one `waypipe server` daemon inside the workload container and
exports `WAYLAND_DISPLAY`, and on a Linux host smolvm starts the matching
`waypipe client` next to your compositor. Run the app; both ends are wired up.

```bash
smolvm machine create --name gui --net --waypipe --image ubuntu:26.04
smolvm machine start --name gui
smolvm machine exec --name gui -- weston-terminal
```

The host client starts on a Linux host when `$WAYLAND_DISPLAY` is set and
`waypipe` is on the host `PATH`, writes `waypipe-client.log` in the machine's
data directory, and exits with the machine. `machine run` and `machine start`
say when it is skipped and why; you can then run one yourself. On macOS
smolvm cannot start it and refuses `--waypipe=host`, since the host's waypipe
cannot run in the Linux guest: use `--waypipe=container`, with a Wayland
compositor and `waypipe client` run by hand:

```bash
waypipe --compress=none -s "$(smolvm machine data-dir --name gui)/waypipe.sock" client &
```

Both ends run with `--compress=none`: the two must agree, and the link is local.

The optional value picks the binary the guest daemon runs:

- `--waypipe` or `--waypipe=host` (default): share a read-only copy of the host
  binary, so both ends are the same build and the image needs no waypipe. It
  needs a glibc as new as the host's: on Alpine or another image without one,
  use `container`; the error when it cannot start says so.
- `--waypipe=container`: use the image's own `waypipe`. The daemon starts on the
  first command after it is installed, with no restart.

In a Smolfile the same choice is `waypipe = "host"` or `waypipe = "container"`.
In `host` mode `machine run`, `create` and `start` refuse the machine on a
host other than Linux and when no `waypipe` is on the host `PATH`, and a host
binary that cannot be shared stops it from starting, with the reason.

waypipe must support `--vsock` (0.9 or later) on the host and, for `container`,
in the guest. `--waypipe` needs `--image`: the daemon runs in the workload
container, and a bare machine or a VM-mode pack has none, so it is refused up
front. The daemon starts with the machine's container, so an app run as the
machine's workload or in the background has a display, and again before each
command when it is down. When it cannot start, `machine exec` prints the
reason, with the daemon's own last lines, on stderr and an interactive session
prints it first.

## X11: `--x11`

`--x11` bridges a guest vsock port (guest to host CID 2, port 7002) to the
Unix socket of the X server the host `$DISPLAY` names, and the agent exports
`DISPLAY=:10` in the guest. `machine run` and `machine start` resolve it each
time, and refuse to start the machine, with the reason, when `$DISPLAY` is
unset, is not a local display (`:N` or a socket path), or names no socket. On
macOS `--x11` takes XQuartz's own `$DISPLAY`, the socket path its launch agent
sets.

```bash
smolvm machine create --name xgui --net --x11 --image ubuntu:26.04
smolvm machine start --name xgui        # with $DISPLAY set
xhost +si:localuser:$USER               # allow the bridged connections
smolvm machine exec --name xgui -- sh -c 'apt-get install -y x11-apps && xeyes'
```

The bridge is a byte pipe and cannot pass file descriptors, so MIT-SHM and DRI3
fall back to wire transport: correct, but slower. Prefer `--waypipe` for
per-window integration and GPU buffers.

Restoring a live checkpoint and `machine run --from` refuse both flags by name,
and `machine pause` and `machine checkpoint` refuse a machine that has either:
neither bridge can be attached to a restored guest.
