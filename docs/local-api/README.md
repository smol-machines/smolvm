# Driving smolvm over HTTP

The same machine lifecycle the CLI drives, over a local HTTP API, for a program that has to create,
run and delete machines without shelling out. Two rules run through everything here and they are
the same rule: **a 200 is not a result.**

`SKILL.md` is the procedure, `references/api-fields.md` the field names the spec uses, and
`scripts/lifecycle-check.sh` asserts eleven things end to end.

## Starting the server

```bash
smolvm serve start                                   # a Unix socket, the default
smolvm serve start --listen 127.0.0.1:8080           # loopback TCP instead
smolvm serve openapi -o ./openapi.json               # the field names from your binary
```

The default listen path differs per platform (`/tmp/smolvm.sock` on macOS,
`/run/user/<uid>/smolvm.sock` on Linux, `/run/smolvm/smolvm.sock` for a root server on Linux) and
`--help` shows only one; read the path the server reports.

**A plain server has no authentication of any kind.** Whoever can reach the socket or the port can
create and run machines, so treat it as equivalent to a shell on the host, and prefer the Unix
socket. A `--listen` address that is not loopback (`0.0.0.0`, `::`, a LAN or public IP) is refused
unless mutual TLS is configured or `--insecure-no-auth` is passed. Mutual TLS is configured from the
environment, and a server started that way still opens a plain loopback listener beside it;
`references/traps.md` has both.

## The endpoints

The key endpoints; `smolvm serve openapi` has the rest.

```
POST   /api/v1/machines                    create           GET    /api/v1/machines            list
GET    /api/v1/machines/:name              get              DELETE /api/v1/machines/:name       delete
POST   /api/v1/machines/:name/start        start            POST   /api/v1/machines/:name/stop  stop
POST   /api/v1/machines/:name/exec         exec             POST   /api/v1/machines/:name/exec/stream  exec, SSE
GET    /api/v1/machines/:name/exec/interactive  exec, WebSocket
POST   /api/v1/machines/:name/execs        exec session     GET    /api/v1/machines/:name/execs/:exec?after=N  its output
POST   /api/v1/machines/:name/execs/:exec/stdin  stdin frame  GET    /api/v1/machines/:name/execs/:exec/attach   WebSocket
DELETE /api/v1/machines/:name/execs/:exec  kill and forget
PUT    /api/v1/machines/:name/files/*path  upload           GET    /api/v1/machines/:name/files/*path  download
GET    /api/v1/machines/:name/logs         logs, SSE        POST   /api/v1/machines/:name/images/pull   pull
POST   /api/v1/machines/:name/pause        pause            POST   /api/v1/machines/:name/resume  resume
POST   /api/v1/machines/:name/resize       live resize      POST   /api/v1/pools                warm branch pool
POST   /api/v1/pools/:name/leases          lease a worker   (see ../branching.md#warm-pools-over-the-api)
```

An exec session is a command the server owns rather than the request that started it: a dropped
connection does not end it. Give it an `execId` (a retried start then finds the same session), read
its output with `?after=` the `next` of the last answer until `done` (each byte comes once, and
`after` tells the server it may drop what precedes it), and send interactive stdin as frames
numbered from 1 (a resent frame is applied once). The server holds 8 MiB of unread output per
session; a command whose reader stays away longer than 120 s is no longer held back, and the reader
is told which offsets it lost. `GET .../logs?ids=true` gives every log line its file offset as the
SSE `id`, and `?after=` (or `Last-Event-ID`) resumes from it.

Machines that ask for nested virtualization (`nestedVirt`) are refused unless the server is started
with `--allow-nested-virt`; turning it off again also keeps existing nested machines from starting.
A `GET` on the files route for a directory returns a listing, `{"entries":[{"kind":..., "name":...,
"size":...}]}`. A file download streams as the guest sends it (no `Content-Length`; a guest error
after the first bytes aborts the response, so check the length you received), with at most 4 MiB
waiting on a slow client. An interactive WebSocket holds at most 4 MiB of output its client has not
read, and a client that disconnects ends its command even while the guest stalls. A machine whose
agent does not answer within 4 s lists as `unreachable`. `DELETE ...?force=true` does not wait on a
running guest: its staged mounts get 30 s to synchronize (later changes are lost) and it is ended
without the shutdown handshake. Pause on macOS before v1.20.0 needs a machine started with `?branchable=true` on the start call,
and this packet's pause steps always start it that way.

## A 200 is not a result

- **A guest command that failed still returns HTTP 200.** The body carries `exitCode`; assert that,
  not the status.
- **Unknown fields in a create body are refused with `422` from v1.22.2**, with a message that
  names the field; before it they were accepted and ignored. Export the spec and read the schema
  before writing a body.
- **Upload after the workload container is running, never before.** An upload before it returned
  200 with a resolved path and a byte count for a file that was then unreadable.
- **Stopping the server leaves its machines running.** Delete them first.

`SKILL.md` carries the dates and the hosts for each of those.
