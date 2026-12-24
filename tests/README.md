# smolvm Tests

Integration tests for smolvm. All tests invoke the `smolvm` binary directly
against real VMs — no mocking.

---
## Runner: `run_tests.sh`

Single entry point for all test suites.

```bash
./tests/run_tests.sh                      # all 12 feature suites (~10 min)
SMOLVM_SKIP_SLOW=1 ./tests/run_tests.sh   # skip tests with long sleeps (~5 min)
./tests/run_tests.sh bare network         # specific groups only
```

### Feature suites (run by default)

| Group | Suite file | Tests | Notes |
|---|---|---|---|
| `bare` | `test_machine_bare.sh` | 22 | Lifecycle, exec, shell, file I/O, observability |
| `db` | `test_db.sh` | 6 | DB state persistence, VM state transitions |
| `network` | `test_network.sh` | 17 | Network disable, DNS, egress, DNS filter, Smolfile allow_hosts |
| `volumes` | `test_volumes.sh` | 9 | virtiofs mounts, hot reload, DAX, /workspace priority |
| `ports` | `test_ports.sh` | 6 | Port mapping and listing, cross-VM conflict detection, live and auto ports |
| `storage` | `test_storage.sh` | 12 | Overlay, image list, prune, storage resize |
| `resources` | `test_resources.sh` | 8 | CLI validation — no VMs required |
| `reliability` | `test_reliability.sh` | 5 | Concurrency, state probe, ls-does-not-kill-vm |
| `run` | `test_machine_run.sh` | 25 | Ephemeral `machine run` scenarios |
| `image` | `test_machine_image.sh` | 13 | Image-based VMs, exec-join, large stdout |
| `local-image` | `test_machine_local_image.sh` | 6 | Local images: save-archive (file/stdin), rootfs dir, stdin + Dockerfile guards (needs docker) |
| `packed` | `test_machine_packed.sh` | 2 | `.smolmachine` create and cp |

### Extended suites (opt-in only)

These are not included in the default run. Pass the group name explicitly:

```bash
./tests/run_tests.sh cli
./tests/run_tests.sh api
./tests/run_tests.sh virtio-net
./tests/run_tests.sh smolfile
./tests/run_tests.sh pack
./tests/run_tests.sh pack-quick     # pack tests, skip large image pulls
./tests/run_tests.sh gpu            # requires GPU hardware
./tests/run_tests.sh connections    # 10k concurrent + 100k churned guest connections per backend
```

| Group | Suite file | Tests |
|---|---|---|
| `cli` | `test_cli.sh` | 10 |
| `api` | `test_api.sh` | 25 |
| `virtio-net` | `test_virtio_net.sh` | 6 |
| `smolfile` | `test_smolfile.sh` | 49 |
| `pack` / `pack-quick` | `test_pack.sh` | 39 |
| `gpu` | `test_gpu.sh` | 14 |
| `connections` | `test_connections.sh` | 4 |

### Environment variables

| Variable | Effect |
|---|---|
| `SMOLVM` | Override binary path |
| `SMOLVM_SKIP_SLOW=1` | Skip tests with intentional sleeps ≥ 25 s (docker-in-vm, ls-probe loops, egress refresh) |
| `TEST_FILTER` | Only run tests whose display name contains this substring |
| `FAIL_FAST=1` | Stop on first failure |

---

## Unit tests

No VM required. Run via cargo:

```bash
cargo test
```

## HTTP deletion failure recovery (Linux and macOS)

`test_api_delete_cleanup.py` starts a dedicated server with private state and
real machines. Run as a non-root user so the host permission fault is effective:

```bash
SMOLVM_LIB_DIR=/path/to/lib SMOLVM_AGENT_ROOTFS=/path/to/agent-rootfs \
  python3 tests/test_api_delete_cleanup.py /path/to/smolvm
```

On Linux, the user needs KVM access. On macOS, the binary must be signed with
`smolvm.entitlements`; set `DYLD_LIBRARY_PATH` to the runtime library directory
if needed. The test gives only its child server a temporary home on macOS,
keeping the user's normal database and machines separate.

Use matching runtime libraries, guest rootfs, and the usual disk templates beside
the binary. The test checks HTTP errors, retained records after a server restart,
suppression of automatic restart, explicit cleanup retry, and pool retirement
retry. It restores permissions and cleans up its own machines in `finally`.
Logs and JSON observations remain in the printed temporary directory. Add
`--expect-bug` when testing the previous implementation to reproduce its false
success and missing records. This test does not assert a total pool capacity limit.

## Branching after an update (Linux, before every release)

`test_branch_after_update.sh` starts machines from a pack with a released
smolvm, then branches and checkpoints them with the new one while they are
still up. It covers what each start does and a machine that is already up has
not had. Run it as root, where every machine has a user of its own:

```bash
sudo SMOLVM_BIN=/path/to/new/smolvm SMOLVM_OLD_BIN=/path/to/released/smolvm \
  tests/test_branch_after_update.sh
```

## Memory pressure pause and resume (Linux)

`test_api_memory_pressure_resume.py` starts a dedicated server with private
state in its own systemd user scope and moves that scope's `MemoryMax`, which
the memory pressure guard reads as the host's available memory. It checks that
the guard pauses a branch child (never its source) when memory runs short, and
resumes the same execution when memory recovers:

```bash
SMOLVM_LIB_DIR=/path/to/lib SMOLVM_AGENT_ROOTFS=/path/to/agent-rootfs \
  python3 tests/test_api_memory_pressure_resume.py /path/to/smolvm
```

It needs KVM access and a systemd user manager that delegates the memory
controller, and skips otherwise. No image is pulled. Add `--expect-bug` when
testing the previous implementation to reproduce its failure: every guard
resume finds the VM lock still held by the server, and the child stays paused.

---

## Benchmarks

```bash
./tests/bench_vm_startup.sh         # VM cold/warm start time
./tests/run_tests.sh bench          # same, via runner
```

---

## Binary discovery

Tests find the `smolvm` binary in this order:

1. `$SMOLVM` environment variable
2. `target/release/smolvm` (cargo build output)
3. `dist/smolvm-*-darwin-*/smolvm` or `dist/smolvm-*-linux-*/smolvm`

---
