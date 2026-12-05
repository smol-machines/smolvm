# The local API on Windows

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64 (Intel Core Ultra 9 185H, 31.6 GB), in an elevated session, twice, as against v1.38.3
the same day, and on 2026-12-02 against v1.38.2 the same way; the sections "On v1.39.0", "On
v1.38.3", "On v1.38.2", "On v1.34.0" and "On
v1.22.2" have what changed.
The rest of this page is the **2026-09-11 run against v1.14.6** on UBR 9445.

The whole lifecycle works, over **loopback TCP only**. Two v1.22.2 results differ from the v1.14.6
record below, both of them about a request stopped before it reaches a machine.

## On v1.39.0

Everything in "On v1.38.3" held, in both runs, the 409 after a `resume` included (4 of 4, the
text still at `src/db/launch_admission/review.rs:150` at v1.39.0); `serve openapi` wrote 299629
bytes.

## On v1.38.3

Everything in "On v1.38.2" held, in both runs:

- The lifecycle passed, `pause` and `resume` on a machine started without `branchable` included.
- **The 409 after a `resume` is still there**: `stop` straight after `resume` answered 409 with
  the same body 4 of 4 times, and where an `exec` followed, `stop` then answered 200; the text is
  still `src/db/launch_admission/review.rs:150` at v1.38.3. Run an `exec` before `stop`.
- A `unix://` listen and a listen address that is not loopback were both refused as below.
- `serve openapi` wrote 298921 bytes, `info.version` still `0.5.2`, with the same `pause`,
  `resume` and `checkpoint` routes.
- A `serve` started with `Start-Process` from a PowerShell process that then exited was still
  answering `/health` 11 s later.

## On v1.38.2

- The lifecycle passed in both runs: create, a file PUT before start, a bodiless start (200),
  `exec` with `exitCode` 0 and a failing one with `exitCode` 3 on HTTP 200, the stream (three
  `data: line` events and `event: exit` with `{"exitCode":0}`), both file round trips (the early
  PUT read back `PREPAYLOAD`), the 422 naming the accepted fields, and the 404 bodies.
- **`pause` and `resume` work over the API on a machine started without `branchable`**, where
  v1.34.0 answered 500: both returned the machine, `paused` and then `running` with a new `pid`.
- **After a `resume`, the next `stop` or `DELETE` answers 409** until something else touches the
  machine: `{"error":"machine execution changed since this handle was acquired","code":"CONFLICT"}`,
  3 of 3 times with `stop` straight after `resume`. An `exec` after the `resume` cleared it: `stop`
  then answered 200, and with an `exec` between the two from the start, `stop` answered 200 the
  first time. The text is `src/db/launch_admission/review.rs:150` at v1.38.2. So after a `resume`,
  run an `exec` before `stop`, or retry the `stop` after one.
- **A listen address that is not loopback is refused before it binds** (#2494): `refusing to serve
  the API on <address>:<port> without authentication: it is not a loopback address`. Loopback
  needs nothing new.
- `serve openapi` wrote 298816 bytes, `info.version` still `0.5.2`, and the spec now carries
  `/pause`, `/resume`, `/checkpoint` and `/pause/checkpoint` under `/api/v1/machines/{name}`.
- A `serve` started with `Start-Process` from a PowerShell process that then exited was still
  answering `/health` 11 s later, as on v1.22.2.

## On v1.34.0

- The lifecycle passed again, with the packet's `cmd` that keeps the workload up: create, a file
  PUT before start, a bodiless start (200), the workload ready at once, `exec` with `exitCode` 0
  and a failing one with `exitCode` 3 on HTTP 200, the stream (three `data: line` events and
  `event: exit` with `{"exitCode":0}`), both file round trips (the early PUT read back
  `PREPAYLOAD`), stop, delete, a 404 with `NOT_FOUND`, and `{"machines":[]}`.
- **`POST .../pause` fails on a machine started without `branchable`**, with HTTP 500 and
  `{"error":"libkrun save failed: ERR EIO capture VM: VM snapshot/restore failed: guest-memory
  dump: The supplied user buffer is not valid for the requested operation. (os error
  1784)","code":"INTERNAL_ERROR"}`. The machine keeps running. The CLI's `pause` and `checkpoint`
  fail the same way; the `branch-and-checkpoint` packet's `references/platforms.md` has the
  releases. Start the machine branchable if it will be paused.
- `serve openapi` wrote 218701 bytes, `info.version` still `0.5.2`; the rest of the section below
  held.

## On v1.22.2

- The lifecycle passed: create, a file PUT before start, start, `exec` with `exitCode` 0 and a
  failing one with `exitCode` 3 on HTTP 200, the file round trip, stop, delete, and
  `{"machines":[]}`. The file PUT before start survived the start again.
- **A bodiless POST to `start` returns 200**, from v1.21.0, where the section below records 415.
- **Error bodies are there.** `curl.exe` read the 422's text,
  `Failed to deserialize the JSON body into the target type: memory: unknown field ...`, and a
  missing machine's 404 as `{"error":"machine 'nope' not found","code":"NOT_FOUND"}`. Only the 404
  for a path without `/api/v1/` has no body. PowerShell 5.1's `Invoke-WebRequest` returned an
  empty string for all of them, which is what the earlier runs below recorded as empty bodies.
- `--listen unix://...` is refused: `parse listen address: invalid address ...: expected
  ADDR:PORT`.
- `serve openapi` wrote 174089 bytes, `info.version` still `0.5.2`.
- A `serve` started with `Start-Process` from a PowerShell process that then exited normally was
  still answering `/health` 12 s later.

## Starting the server

`machine start` on the CLI never returns to a caller that captures its output. The HTTP API is a
clean way to drive smolvm from PowerShell precisely because it avoids that, but the server itself
still has to be launched without capturing:

```powershell
Start-Process -FilePath $exe -ArgumentList @('serve','start','--listen','127.0.0.1:18899') `
  -RedirectStandardOutput serve.out -RedirectStandardError serve.err -WindowStyle Hidden -PassThru
```

## What was observed

On v1.14.6, against routes under `/api/v1/`:

```
openapi info.version : 0.5.2
health         : {"status":"ok","version":"1.14.6","machines":{"total":1,"running":0},"uptime_seconds":6}
POST machines  : {"name":"wapi","state":"created","cpus":2,"memoryMb":2048,...,"network":true,...}
POST start     : {"name":"wapi","state":"running","pid":21368,...,"rssMb":167,...}
POST exec      : {"exitCode":0,"stdout":"WIN_API_OK\nLinux x86_64\n","stderr":"",...}
PUT  files     : {"path":"/root/w.txt","size":10}
GET  files     : WINPAYLOAD
POST stop      : {"name":"wapi","state":"stopped",...}
DELETE machine : ok
GET  machines  : {"machines":[{"name":"wd",...}]}
http://127.0.0.1:18899/api/v1/machines/nope -> 404 body ''
```

`serve openapi -o spec.json` wrote 157345 bytes on v1.14.6, and 153291 on v1.14.2.

## Two ways a request fails before it reaches a machine

Both were found by getting them wrong. Neither produces a body you can read.

- **The routes are under `/api/v1/`.** A bare `POST /machines` returns **404** with an empty body,
  which reads exactly like a missing machine rather than a missing prefix. `serve openapi` is
  where the full route list comes from.
- **A bodiless POST needs an explicit content type.** `POST /api/v1/machines/{name}/start` with no
  body returns **415 Unsupported Media Type**. It succeeds with an empty JSON body and the header
  set:

  ```powershell
  Invoke-RestMethod -Method Post -Uri "$base/api/v1/machines/wapi/start" `
    -Body '{}' -ContentType 'application/json'
  ```

  The same applies to `stop`.

## Four Windows differences that change how you write a client

- **The Unix socket transport is not available.** `--listen unix://...` is refused with `expected
  ADDR:PORT`. Loopback is therefore the only boundary you have, and there is no
  authentication, so treat the port as equivalent to a shell on the host.
- **The create field is `network`, not `net`.** The same as everywhere, but it matters more here
  because of the next point.
- **PowerShell 5.1's `Invoke-WebRequest` puts error bodies where a quick read misses them.** The
  server sends `{"error":"...","code":"..."}` as on macOS and Linux. In PowerShell it is in
  `$_.ErrorDetails.Message` inside `catch`, and `curl.exe` prints it; the earlier runs here read
  the response another way and recorded the bodies as empty.
- **`serve openapi` reports `info.version "0.5.2"`** while `/health` on the same server reports
  the binary's version, on v1.22.2 as on v1.14.6, and on macOS too.

## One result that differs from Linux, and does not clear it

**A file PUT before `start` survived the start on this host**, on v1.14.2 and again on v1.22.2. On Linux the same sequence lost the
file. That does not lift the ordering rule in `references/traps.md`: the rule costs nothing, the
loss is real on Linux, and the Windows result is one run. Upload after a successful `exec`.

## Everything else about Windows

State stays in the profile unless `SMOLVM_DATA_DIR` moves it, from v1.38.2, and reached 30 GB
in one session, `machine list` is not read-only, and PowerShell renders the exe's stderr as error
records on a fully successful run. Those are in the `install` and `teardown` packets.
