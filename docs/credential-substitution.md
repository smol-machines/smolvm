# Credential substitution

Give a workload a credential it can use but never read. The guest receives an
opaque placeholder in the environment variable it expects; the host replaces
the placeholder with the real value only on HTTPS requests to the hosts you
allow, and only inside a request header. The value never enters the machine,
its record, or a checkpoint.

```sh
NOTION_API_KEY=secret_… smolvm machine create --name notes --image alpine:3.20 \
  --credential notion=NOTION_API_KEY@api.notion.com
smolvm machine start --name notes

smolvm machine exec --name notes -- sh -c \
  'echo "$NOTION_API_KEY"; curl -sS -H "Authorization: Bearer $NOTION_API_KEY" \
   -H "Notion-Version: 2022-06-28" https://api.notion.com/v1/users/me'
# SMOL_PLACEHOLDER_NOTION_7F3A…      <- all the guest ever holds
# {"object":"user", …}                <- Notion received the real key
```

The same placeholder sent anywhere else — another host, a query string, or a
request body without an explicit form-body binding — is refused or travels as
the literal placeholder string.

A binding can instead set a header outright, so the guest needs no
placeholder at all (see [Setting a header](#setting-a-header)).

## Declaring bindings

A binding names a credential, the guest variable that receives its
placeholder, and the exact hosts it may be sent to. It never carries the value.

Command line (repeatable, implies `--net`):

```sh
--credential NAME=ENV_VAR@HOST[,HOST...][:body][:set-header=HEADER]
```

Smolfile:

```toml
[network]
allow_hosts = ["api.notion.com", "api.github.com"]   # optional

[[network.credentials]]
name = "notion"
environment_variable = "NOTION_API_KEY"
allowed_hosts = ["api.notion.com"]

[[network.credentials]]
name = "github"
environment_variable = "GITHUB_TOKEN"
allowed_hosts = ["api.github.com"]
methods = ["GET", "HEAD"]        # optional; default is every method
```

For an OAuth refresh token sent in a form body, add `:body` to the CLI
binding or set `injection_location = { header = true, body = true }` in a
Smolfile. The host substitutes placeholders only in
`application/x-www-form-urlencoded` request bodies to the binding's hosts and
methods. The default remains header substitution only. For example:

```sh
smolvm machine create --name oauth --image curlimages/curl:8.11.1 \
  --allow-host auth.example.com \
  --secret-file REFRESH_TOKEN=/path/to/refresh-token \
  --credential refresh=REFRESH_TOKEN@auth.example.com:body
```

Inside the VM, `curl -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN"
https://auth.example.com/token` sends the host's current file value as one
percent-encoded form field. The placeholder must be the whole value of its
field; text beside it in the same field (`token=Bearer+$REFRESH_TOKEN`) is
refused. The same placeholder in a header and the form body of one request is
allowed; two different placeholders are refused.

The CLI accepts `:body` and `:set-header=HEADER` together in either order:
`:body:set-header=HEADER` or `:set-header=HEADER:body`.

API (`POST /api/v1/machines`): the same object under `credentials`, with
`injection_location: { "header": true, "body": true }` for form-body
substitution (omit `body` to keep the default).

Rules checked at create:

- `allowed_hosts` are lowercase DNS names, or a whole-label wildcard
  `*.example.com` that matches every subdomain of `example.com` but not
  `example.com` itself (list both to cover both). No IPs, schemes, ports or
  `*.com`-style public-suffix wildcards, and the list must be non-empty. A
  credential is never sent anywhere by default.
- When the machine also has `allow_hosts`, every credential host must fall
  under it. Widening the machine's network never widens a credential, and a
  credential never grants reachability the network does not.
- Binding names and environment variables are unique within a machine.

## Setting a header

A binding with `set_header` sets that request header to the credential's
value on every request to its hosts with its methods, replacing whatever the
guest sent. The value is the whole header value, `Bearer …` or `Basic …`
included. With the CLI form, `ENV_VAR` still receives an unused opaque
placeholder in the guest; the complete secret value and resolved header remain
on the host. This is the shape of a firewall that brokers credentials by
domain, for clients you cannot point at a placeholder (a `git clone` of a
private repository, say).

On the CLI, add `:set-header=HEADER` to the binding. For example, this reads
the complete `GITHUB_AUTH` value from the host environment when the machine
starts and injects it as the `Authorization` header for requests to
`api.github.com`; the guest never receives that secret:

```sh
smolvm machine create --name github --image alpine:3.20 \
  --credential github=GITHUB_AUTH@api.github.com:set-header=authorization
GITHUB_AUTH='Bearer ghp_…' smolvm machine start --name github
```

```toml
[[network.credentials]]
name = "github"
environment_variable = "GITHUB_BASIC_AUTH"   # host variable holding "Basic …"
allowed_hosts = ["github.com", "*.github.com"]
set_header = "authorization"
methods = ["GET", "POST"]
```

- `set_header` is a lowercase header name. Routing, framing and cookie
  headers (`host`, `content-length`, `transfer-encoding`, `connection`,
  `cookie`, …) are refused.
- A request whose method the binding does not allow is forwarded without the
  header, as the guest sent it.
- Two bindings may not set the same header for hosts that overlap.
- If the value cannot be resolved the request fails with a `502` rather than
  going out without it.
- `environment_variable` still names where the CLI reads the value from, and
  still receives a (then unused) placeholder in the guest. A binding whose
  values are supplied by an API caller or embedder may omit it.

## Where the value comes from

The host resolves each binding on every request, in the process `machine start`
launched. A file reference is therefore read fresh each time, so rotating the
file needs no restart. An environment variable is read from the environment
`machine start` ran with, so changing it later, including on a `machine exec`,
has no effect until a restart. `machine resume` starts that process again, so
after a pause the variable is read from the environment `machine resume` ran
with. Both commands warn when it is not set. `machine credentials refresh` hands
a running machine the values in the current shell without a restart.

1. A `[secrets]` reference (or `--secret-env` / `--secret-file`) under the
   **same variable name** as the binding's `environment_variable`. That
   reference feeds the substitution instead of being injected as plaintext.
   An environment variable, file or keychain item is read on every request. A
   `--secret-command` runs once when the machine starts; `machine credentials
   refresh` runs it again and hands a running machine the new value.
2. Otherwise, the host environment variable of that name, as `machine start`
   saw it. This is the `dotenvx run -- smolvm machine start …` path: decrypted
   values live only in the host process.

```toml
[secrets]
NOTION_API_KEY = { from_file = "/run/secrets/notion" }   # rotated in place, read per request
```

Machines created over the HTTP API take their values only from
`PUT /api/v1/machines/{name}/credential-values`. Machines created through the
embedded runtime (`create_machine_with_credentials`) take them only from
`supply_credential_values`. Neither ever falls back to this host's
environment. Supplied values are held in the supplying process's memory,
never written anywhere, and apply from the machine's next start; a running
machine also gets them at once, so its next request to a bound host carries the
new value without a restart. They are held for that machine alone: once it is
deleted, by whichever process, a machine created or restored under its name
gets none of them. A value naming no binding of the machine is
refused, and a running machine that cannot take values live (one started before
live values were supported) fails the call while keeping them for its next start.

A value may be at most 8 KiB (8192 bytes). A longer one is refused where it is
supplied: `machine credentials refresh` and `add`, `PUT …/credential-values`
(`400`), the embedded runtime, and a value handed to a running machine. Read
from a variable or file when a request needs it, a longer value fails that
request with the `502` below and is never sent. The limit bounds how much of a
streamed response the host keeps to scrub a value that arrives split across
chunks.

The same holds for any binding an API caller or embedder adds or changes on a
machine whose values otherwise come from this host
(`PUT /api/v1/machines/{name}/credential-bindings`, `set_credential_bindings`):
it takes only supplied values, at once and at every later start, and never this
host's environment or `[secrets]`. A binding left exactly as it was keeps its
source. Changing a binding's variable, hosts or header drops the value already
held for it, so a value never follows a binding to a new destination, and a
variable that backed a binding defined from this host, and names one of the
machine's `[secrets]` references, is never handed to the workload as plaintext
after such a change. Values the API server or embedder supplied itself are
its own and stay held for a binding across a rebind, new hosts included.
`machine credentials add` makes the bindings it names read this host's values
again; `machine credentials refresh` reads only the bindings defined from this
host. A machine started by smolvm v1.36 or earlier cannot take a binding change
safely while it runs: the change is saved, the call fails (409 over the API),
and the machine keeps the bindings it booted with until its next start.

Bindings need outbound networking. A binding change that would add one to a
machine whose networking is off (after `machine update --no-net`, for example)
is refused (400 over the API) rather than turning egress back on; enable
networking first. Turning networking off (`PUT /api/v1/machines/{name}/network`
with `blocked`) on a machine that has bindings is refused too; remove them
first. `machine update --no-net` clears the bindings itself, and a `[secrets]`
reference that fed one of them stays out of the guest: its variable is unset.

Embedders resolve however they like: the engine asks a `CredentialResolver`
with the machine name, binding name, destination host and port, method and
path, and expects the raw value back. See `crates/smolvm-credentials`.

## What the guest sees

- `ENV_VAR=SMOL_PLACEHOLDER_<NAME>_<random>` in the workload environment,
  for `start`, `exec`, `run` and `shell`. Placeholders are minted once at
  create and stay stable for the machine's lifetime.
- `/run/smol/credentials/ca.pem`: the machine's public CA, mounted read-only.
  It is name-constrained to the policy's `allowed_hosts`, so clients reject
  any certificate it signs for another domain.
  Nothing else in that directory.
- `/run/smolvm/ca-bundle.pem`: the image's own trust roots followed by the
  machine CA and the machine's [extra CA roots](#extra-ca-roots), assembled by
  the guest agent at boot so clients keep trusting public hosts.
- `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
  `NODE_EXTRA_CA_CERTS`, `DENO_CERT`, `AWS_CA_BUNDLE`, `PIP_CERT` and
  `CARGO_HTTP_CAINFO` pointing at the bundle (Node and Deno add it to their own
  roots). curl, Python, Node, Deno, Git and anything using OpenSSL defaults
  work unmodified. A variable the machine sets itself (`-e` at create or on a
  command) wins.
- Chrome and Chromium, which ignore those variables, get the CA through a
  `CACertificates` policy at `/etc/chromium/policies/managed` and
  `/etc/opt/chrome/policies/managed` (`smolvm-credentials.json`), in an image
  container on any distribution. A CA added while the machine runs reaches a
  browser at its next launch.

  The image's system bundle and trust anchors are left alone, so `apt` and
  `dnf` updates of `ca-certificates` keep working and nothing of the machine
  CA is baked into the image. A program that reads only the system store, or
  has its own trust store (Java keystores, some Go binaries with pinned
  roots), needs `ca.pem` added to it.

## Extra CA roots

A machine can trust CA certificates of your own beside the public roots, for
hosts on a company's CA:

```bash
smolvm machine create --name web --extra-ca-roots ./corp-root.pem \
  --credential gh=GH_TOKEN@git.corp.example
```

`--extra-ca-roots PEM_FILE` (repeatable; `machine create`, `machine run`,
`machine update`, with `--remove-extra-ca-roots`), Smolfile
`[network] extra_ca_roots = ["corp-root.pem"]` (relative to the Smolfile), API
`extraCaRoots` (the PEM text) on create and
`PUT /api/v1/machines/{name}/extra-ca-roots` (`{"extraCaRoots": PEM | null}`,
stopped machines only), and the embedded `MachineSpec::extra_ca_roots`.
The files are read when the command runs and the certificates stored in the
machine record, re-encoded, at most 2 MiB; a block that is not a certificate,
such as a private key, is refused. The API takes the PEM content only, never a
path on the server.

They are trusted for that machine alone, in two places:

- **The guest.** Mounted read-only at `/run/smol/trust/roots.pem` and appended
  to `/run/smolvm/ca-bundle.pem` at each boot, with the trust variables above
  and Chrome's policy, for a machine without credentials too. Image pulls in
  the guest trust them as well. A machine with neither credentials nor extra
  roots gets no bundle and no variables, so images keep their own defaults.
- **The interceptor**, for the hosts it forwards to, beside the public roots
  and the host's store. A certificate it refuses fails the request with
  `502 smolvm credentials: upstream request failed: the upstream certificate
  was refused (…)`, and the same cause in the machine's log.

`--trust-host-certs` beside credentials uses this: the host's certificates
become the machine's extra roots instead of a second bundle. A change with
`machine update` or the API applies from the next start and is refused while
the machine is paused, which resumes with the trust it was paused with.

Extra roots never travel in a `.smolmachine` (a pack is run on hosts whose
trust its author does not choose) or a portable checkpoint, as credential
values do not. A checkpoint records only that its guest had the roots mount:
`machine create --from` keeps the mount, with the roots named again by
`--extra-ca-roots`, or empty without them. Either way the resumed guest keeps
the bundle in its captured memory, as it keeps the machine CA; without roots
named again, the interceptor does not trust them and the next cold start
builds a bundle without them. Roots named for a checkpoint captured without
them are refused (the guest resumes with its captured devices); add them with
`machine update` after its first stop.

Extra roots arrived in smolvm 1.38.0, and so did that recorded mount. smolvm
1.37.7 and earlier create a machine from such a checkpoint but cannot start
it: the resumed guest expects a device the older engine does not attach, and
the start fails with `Snapshot("no matching transport to restore device type
26")`. Restore it with 1.38.0 or later, or, to hand a checkpoint to an older
engine, capture it from a machine without roots: `machine update
--remove-extra-ca-roots`, start it, then `machine checkpoint`.

## What happens to a request

HTTPS connections from the guest are redirected to an interceptor running in
the machine's host process, after the machine's egress policy has admitted
the destination. The interceptor reads the TLS server name:

- **A host some binding allows**: TLS is terminated with a certificate issued
  by the machine CA, the request is parsed as HTTP/1.1, and the placeholder is
  replaced in place — the guest supplies `Bearer `, `Basic `, or any other
  surrounding syntax, and only the placeholder changes. The request is then
  sent to the destination address the guest resolved, over a fresh TLS
  connection verified for that host. Responses stream back, including
  server-sent events.
- **Any other host**: the bytes are relayed untouched. The guest sees the real
  server's certificate, and a placeholder in such a request is just a string.
  The server name is read again whenever the server asks for the ClientHello
  again (a TLS 1.3 HelloRetryRequest): a connection that then names another
  host is closed.
- **Any other connection to an address a credential host is served from**:
  relayed only when the server there presents a certificate, valid under a
  trusted root, for the name the connection gives, as other sites of the same
  CDN do. A connection that names no host, or one the server has no such
  certificate for, is closed: the server could answer it as the credential
  host, and that answer would go back unchecked. smolvm looks these addresses
  up when the first connection is made and every minute, and adds each one an
  intercepted request goes to.
- **A TLS handshake whose server name cannot be read** (a ClientHello that is
  malformed, or that with its record headers takes more than 16 KiB): the
  connection is closed. The server could still read from it the name of a host
  some binding allows, and its responses would go back unchecked.

Scrubbing covers what comes back through an intercepted connection. The guest
can still read a value a host stores and shows on another path: a second host
with its own certificate that serves the same data, even when only the `Host`
header of a relayed connection asks for the credential host; a port other than
443; or an address smolvm has not seen the host at. A wildcard such as
`*.example.com` has no address to look up until a host under it is used. Bind
every host that can show the value, and limit the rest with `--allow-host` and
`--enforce-sni`.

Bindings changed while the machine runs apply from the next request. A host a
removed binding allowed stays intercepted until the machine stops, with nothing
substituted and its old placeholder refused, so its responses are still
scrubbed of values sent there. It keeps the limits of an intercepted host
(below): HTTP/1.1 only, no WebSocket upgrades or gRPC, and a `br` or `zstd`
response refused. Connections relayed untouched to a host that a new binding
allows are closed before the binding takes effect. If one does not close within
two seconds, or another change is still being applied, the running machine
keeps its current bindings and the call fails (`409` over the API), but the new
bindings are already saved: they apply from the machine's next start, and until
then a new `exec` session gets the new placeholders, which the running machine
refuses (`403`, unknown placeholder). Retry the change, or restart the machine.
A value bound while a response streams is scrubbed from the rest of that
response.

Refused with a `403` and a one-line reason in the body:

- a placeholder in the path or query string, or in a form body when the
  binding lacks `:body`;
- a placeholder in a routing or framing header (`Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, `Cookie`, …);
- more than one placeholder in a request;
- under `:body`, a placeholder that is not the whole value of a form field
  (`name=$TOKEN`, up to the next `&` or the end of the body);
- a placeholder the machine did not mint, or one whose binding does not allow
  this host or method (`405`).

Under `:body`, the binding's placeholder sent to its host in a body that is not
`application/x-www-form-urlencoded`, with no placeholder in a header, is
refused with a `415`.

Only a form body is a place for substitution. Placeholder text in any other
body, such as a JSON request, is the workload's data: it is forwarded as
written and never counts toward the one-placeholder rule. An agent whose
conversation history quotes a placeholder, or a tool's masked print of one
(`gh auth status` shows `SMOL_PLACEHOLDER_GITHUB_****`), keeps working.

Anywhere in a request, only a whole placeholder counts: one the machine
minted, or text in the shape every placeholder has (`SMOL_PLACEHOLDER_`, an
uppercase tag, `_`, 32 uppercase hex digits), which is refused as unknown if
the machine did not mint it. Text that only begins like one, such as that
masked print or a truncated copy, is data in the path, the query, a header or
a form body alike, and is forwarded as written.

`502 smolvm credentials: upstream request failed: …` means the request could
not be forwarded, and says why: a refused upstream certificate (add its CA as
an [extra CA root](#extra-ca-roots)), a connection that failed, and so on.

`502 smolvm credentials: credential unavailable` means the host could not
resolve the binding — the variable is unset, the file is missing or
unreadable, the value has control characters, or it is longer than 8 KiB. Details are in the machine's
host log, never in the response.

A request to an allowed host that carries no placeholder is forwarded as is.

## Branching and checkpoints

`machine branch` children inherit the golden's placeholders and trust the same
CA, so processes restored from the snapshot keep working without restarting.
Each child resolves under its own machine name: a resolver can hand different
values to different branches, or refuse one branch, without touching the rest.
Values supplied for the golden (over the API or the embedded runtime) are used
by its branches too, until values are supplied for a branch itself.

Placeholders, the policy and the CA travel with portable checkpoints, so
processes captured in a checkpoint keep trusting the interceptor after a
restore. So does each CA added for a host bound while the machine ran. Values
never travel: supply them again for the restored machine.

A machine resumed after a pause, restored from a checkpoint, or branched is
handed the CAs its bindings need when it comes back, as is a running machine
before its interceptor signs a newly bound host. The agent rebuilds the trust
bundle files, so new connections from clients that read them per connection
trust the host; a process that loaded its trust when it started (Node with
`NODE_EXTRA_CA_CERTS`, for one) needs a restart first. A guest agent that
cannot take a pushed CA bundle (smolvm 1.36.0 and earlier) still has removed
bindings revoked at once, and the bindings that need a CA it may not have read
yet apply from its next start (`deferred`). A guest never loses a CA it
trusts: one added for a host no binding names any more signs nothing for it.
A checkpoint carries only the CAs the machine's bindings may be signed with or
its guest trusts, not those a branch sharing them added for its own hosts.

A checkpoint whose CAs exceed 64 KiB (dozens of hosts bound while it ran)
cannot be restored by smolvm 1.36 or earlier, which refuse it as an unexpected
credential CA asset. Those versions restore only the machine CA from any
checkpoint, so hosts bound while it ran fail TLS until the restored machine
restarts.

## Backends and limits

- A credential policy selects the `virtio-net` backend by default (like
  `--allow-host` does). `--net-backend tsi` works only with a libkrun that
  provides `krun_set_stream_intercept`; otherwise start fails with a message
  saying so.
- A machine on a Kubernetes pod network gets no substitution: its bridge
  carries guest traffic around the interceptor. One that already has bindings
  still boots, runs no interceptor and logs a warning, and its placeholders go
  out as they are; no value is resolved for it. Adding or changing a binding on
  it is refused (`422` over the API).
- Interception covers port 443. Plaintext HTTP on port 80 and other ports are
  relayed without substitution.
- The guest side is HTTP/1.1 (the interceptor negotiates `http/1.1` only);
  upstream may be HTTP/2. WebSocket upgrades and `CONNECT` are refused on
  credential hosts.
- Request bodies are buffered up to 8 MiB on credential hosts; responses are
  not buffered.
- Values are replaced in responses as they are, or in JSON, percent or Base64
  spelling. To keep that possible, a request asks for no byte range, compression
  or charset that hides ASCII (UTF-16, for example), and a response that comes as
  one anyway is answered with `502` (a gzip or deflate body is decoded instead). An
  upstream that transforms a value in another way can still return it: this is
  substitution, not data-loss prevention.

## Comparison with `--secret-env` / `--secret-file`

Those inject the plaintext into the guest environment: convenient, but a
compromised workload can read and exfiltrate it. A credential binding gives
the workload the *ability to use* the value at named hosts and nothing else.
Use secrets injection for values a program must read (a database URL it
parses); use credential bindings for bearer tokens and API keys sent in headers
or form bodies to explicit hosts.

## External host interceptor

A local orchestrator can own interception instead of using the built-in
credential resolver:

```sh
smolvm machine create --name worker --net --image alpine:3.20
SMOLVM_INTERCEPTOR_TOKEN="$TOKEN" smolvm machine start --name worker \
  --egress-interceptor 127.0.0.1:43123
```

The address must be loopback; IPv6 uses `[::1]:43123`. `TOKEN` is the same
random 32-byte token held by the interceptor, encoded as 64 hexadecimal
digits. It is read from the host environment, never forwarded to the guest
or saved in the machine definition. After the first intercepted start, the
machine record remembers that interception is required. Supply the address
and token on every later start; starts without them fail closed. A running
machine must be stopped before changing the endpoint.

Stop any monitor process first. To intentionally return a stopped machine to
normal network egress, run
`smolvm machine update --name worker --no-egress-interceptor`, or send
`{"noEgressInterceptor":true}` to `POST /api/v1/machines/worker/egress`. The
next start then uses the machine's regular network policy. `machine status`
and `GET /api/v1/machines/worker` show whether the requirement is set
(`egressInterceptorRequired`).

For automatic restarts, pass the same options to the monitor process:

```sh
SMOLVM_INTERCEPTOR_TOKEN="$TOKEN" smolvm machine monitor --name worker \
  --restart always --egress-interceptor 127.0.0.1:43123
```

The API can also bind the interceptor in the start request body:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/machines/worker/start \
  -H 'Content-Type: application/json' --data-binary @- <<EOF
{"egressInterceptor":{"address":"127.0.0.1:43123","token":"$TOKEN"}}
EOF
```

The API server keeps the binding in memory for automatic and implicit restarts,
but never writes the token to the machine record or returns it in responses.
After the API server itself restarts, supply the binding again on the next
stopped-machine start. A running machine must be stopped before rebinding.
Every start path fails closed if the binding is unavailable. Keep the
interceptor service available before starting or restarting the machine.

This selects `virtio-net` and redirects every admitted outbound TCP connection,
including non-HTTPS ports and IPv6, to the service. The machine's egress
allowlist still applies before interception. Gateway DNS remains host-managed;
other outbound UDP and ICMP are blocked. An unavailable interceptor, rejected
connection, or failed handshake never falls back to dialing the destination.
TSI, named/pod networks, and simultaneous built-in credential bindings are
rejected. The versioned mediated mode supports API branches and checkpoint
restore with a fresh binding; see [mediated egress](mediated-egress.md).

The service implements the existing handshake in
[`smolvm-protocol::intercept`](../crates/smolvm-protocol/src/intercept.rs):
validate the per-launch token and original destination, send a one-byte
connection verdict, then handle the stream. Use a different token for each
machine launch to associate connections with its policy. The service owns
TLS handling and credential resolution; the caller installs its CA and
placeholder environment variables in the guest. No `HTTPS_PROXY` setting is
needed.
