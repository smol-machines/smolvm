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
percent-encoded form field. The same placeholder in a header and the form body
of one request is allowed; two different placeholders are refused.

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
value on every request to its hosts with its methods (for an MCP binding, only
at its endpoint), replacing whatever the guest sent. The value is the whole header value, `Bearer …` or `Basic …`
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
- A request whose method the binding does not allow, or, for an MCP binding,
  whose path is not its endpoint, is forwarded without the header, as the
  guest sent it.
- Two bindings may not set the same header for hosts that overlap, unless they
  are for different MCP endpoints.
- If the value cannot be resolved the request fails with a `502` rather than
  going out without it.
- `environment_variable` still names where the CLI reads the value from, and
  still receives a (then unused) placeholder in the guest. A binding whose
  values are supplied by an API caller or embedder may omit it.

## Scoping an MCP endpoint

A binding with an `mcp` table is an MCP binding. Its scope names one
[Model Context Protocol](https://modelcontextprotocol.io) endpoint on the
binding's hosts, and the tools, resources and prompts a request there may use.
The credential is sent only to that endpoint, and every request to the endpoint
is checked against the scope. An agent in the guest can then use a server whose
credential grants every tool, and still call only the tools you list.

```toml
[[network.credentials]]
name = "docs"
environment_variable = "DOCS_MCP_AUTH"   # host variable holding "Bearer …"
allowed_hosts = ["mcp.example.com"]
set_header = "authorization"
mcp = { path = "/mcp", tools = ["search_*", "fetch"], resources = ["docs://*"] }
```

Over the API, the same object goes under a binding's `mcp`. The CLI has no
`--credential` form for it; `machine credentials add` keeps the scope of a
binding it replaces.

- `path` is the endpoint's path, without a query. A request's path is compared
  with it as a server may route it, so `/mcp/`, `/MCP` and `/m%63p` are the
  endpoint `/mcp` too.
- `tools`, `resources` and `prompts` hold case-sensitive patterns in which `*`
  matches any run of characters, including none. Nothing is allowed unless
  listed; `["*"]` allows everything of that kind. A resource template is
  matched as written: `docs://*` covers `docs://{path}`. A resource URI with a
  `.` or `..` segment, escaped or not, is never allowed. A list holds at most
  256 patterns, each at most 1024 bytes.
- smolvm checks the tool a request calls (`tools/call`), the resource it reads,
  subscribes to or unsubscribes from (`resources/read`, `resources/subscribe`,
  `resources/unsubscribe`, `subscriptions/listen`), the prompt it gets
  (`prompts/get`), and the prompt or resource it completes
  (`completion/complete`). If the scope does not allow one of them, the whole
  request, batch included, is refused with a `403` before any value is
  resolved, and nothing is sent.
- Requests that name none of these, such as `initialize`, `ping` and the
  `*/list` requests, are forwarded, and so are the client's notifications and
  its responses to the server. Task requests (`tasks/*`) are forwarded only
  when the scope allows every tool, since a server may answer them for any
  task the credential started. A method smolvm does not know is refused, so
  one a later protocol revision adds is not forwarded unchecked.
- A request body must be one JSON-RPC message or a batch. Keys are matched
  whatever their case (`Method` counts as `method`), and a body in which any
  object repeats a key in any case is refused, tool arguments included, so
  smolvm and the server cannot read different copies. Method names are matched
  exactly. A request with no body (the `GET` that opens a stream, the `DELETE`
  that ends a session) is forwarded.
- The answer to a list request (`tools/list`, `prompts/list`, `resources/list`,
  `resources/templates/list`) leaves out the entries the scope does not allow,
  so a client is not offered what it cannot use. To do this smolvm reads a JSON
  answer whole, and each server-sent event of a streamed one until it ends,
  each up to 64 MiB after decompression. A larger JSON answer fails with a
  `502`; a larger event ends the stream, or fails with a `502` if the response
  was compressed and read whole before forwarding. The event limit applies
  to each event, not the entire stream. No other response is held back for
  list filtering.
- When more than one binding scopes the same endpoint, a request, and a list
  entry, must be allowed by each of them. Bindings for different endpoints on
  one host may set the same header.
- A placeholder for an MCP binding sent to any other path is refused (`403`),
  and a `set_header` binding sets its header only at its endpoint. An MCP
  binding cannot set `injection_location.body`: MCP requests carry no form
  body.

What a scope does not cover:

- The scope narrows what the host-held credential can do. A guest that holds
  a credential of its own for the same server, such as a session it was handed
  or a token it obtained itself, can still reach the server where smolvm does
  not look: on another port, under another name for the server, or at another
  path the server routes to the same handler.
- A server on the deprecated HTTP+SSE transport (protocol revision 2024-11-05)
  takes requests at a second URL it announces on its stream. Requests to that
  URL are not checked, so a scope does not restrict such a server. Set `path`
  to a Streamable HTTP endpoint.
- A refusal is an HTTP `403` with a one-line reason, not a JSON-RPC error; a
  client reports it as a failed request.

## Where the value comes from

The host resolves each binding on every request, in the process `machine start`
launched. A file reference is therefore read fresh each time, so rotating the
file needs no restart. An environment variable is read from the environment
`machine start` ran with, so changing it later, including on a `machine exec`,
has no effect until a restart.

1. A `[secrets]` reference (or `--secret-env` / `--secret-file`) under the
   **same variable name** as the binding's `environment_variable`. That
   reference feeds the substitution instead of being injected as plaintext.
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
new value without a restart. A value naming no binding of the machine is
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
source. Changing a binding in any other way, its variable, hosts, header or
MCP scope included, drops the value already held for it, so a value never follows a binding to a new destination, and a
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
first.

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
- a placeholder the machine did not mint, or one whose binding does not allow
  this host or method (`405`);
- a placeholder for an MCP binding sent to a path other than its endpoint;
- a request to a scoped MCP endpoint that the scope does not allow, that uses
  a method smolvm does not know, or whose body is not JSON-RPC smolvm can check
  (see [Scoping an MCP endpoint](#scoping-an-mcp-endpoint)).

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

A checkpoint carries each binding's MCP scope, and a restore keeps it as
captured; re-authorizing a binding with a different scope is refused. smolvm 1.40.12 and earlier refuse a binding with an `mcp`
field: they cannot restore such a checkpoint, and one machine record holding a
scope makes their machine database unreadable. Remove the scope, or the
machine, before going back to such a version.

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
  not buffered, except the answer to a list request on a scoped MCP endpoint
  (see [Scoping an MCP endpoint](#scoping-an-mcp-endpoint)).
- An upstream can still return a credential in its response body. This is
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
`smolvm machine update --name worker --no-egress-interceptor`. The next start
then uses the machine's regular network policy.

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
