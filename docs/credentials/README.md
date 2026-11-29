# Credentials a workload can use and never read

[Credential substitution](../credential-substitution.md) is the reference: bindings, where the
value comes from, what the guest sees, what happens to each request, the limits, and the external
interceptor. `SKILL.md` is the agent procedure, with scripts that prove on your own host that the
value stays out of the machine. This page records what the procedure measured beside the
reference.

## When a value from the environment is read

An environment value is the one `machine start` saw
([Credential substitution](../credential-substitution.md#where-the-value-comes-from)). Observed on v1.18.2:
unsetting or changing the variable for a later `machine exec` changed nothing, and starting the
machine with it unset gave `502 smolvm credentials: credential unavailable`. So rotate a value from
the environment by restarting the machine, and use a file reference for one that has to rotate
under a running machine.

## Which certificates the bound host may present

The interceptor checks the bound host's certificate against the public roots compiled into
smolvm, the trust store of the host it runs on (`SSL_CERT_FILE` and `SSL_CERT_DIR` in the
environment of `serve` or the CLI select it), and the machine's
[extra CA roots](../credential-substitution.md#extra-ca-roots). A host on a company's own CA
needs that CA in one of them; the extra roots are the setting meant for it, scoped to one machine
and stored in its record.

Measured on v1.22.2 against a local HTTPS server with a self-signed certificate for the bound
name and no extra roots: the containment checks all passed, and the request carrying the
placeholder came back `502`, with nothing reaching the server. The reply now names the cause,
`upstream request failed: the upstream certificate was refused (UnknownIssuer); if the host uses
a private CA, add it to the machine's extra CA roots`, and the machine's log has the same line.
A `SSL_CERT_FILE` the machine's process cannot read (outside its sandbox, or not readable by the
per-machine uid of a root `serve`) is skipped by the store loader, so the interceptor logs a
warning naming the file when the machine starts; the extra roots are read by the CLI or `serve`
itself and handed over as bytes, so they never have that problem.
