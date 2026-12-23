# Installing smolvm on Windows

## Contents

- Preflight, before anything is downloaded
- Install from the zip
- Prove the boot
- State, and what you cannot move
- The trap that breaks every script: captured output never returns
- When a boot fails, read the guest console before cleaning up
- Other Windows behaviour worth knowing at install time

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64 (Intel Core Ultra 9 185H, 31.6 GB), in an elevated session, twice: the preflight, the
checksum, the boot (`HELLO_FROM_WINDOWS`, `Linux 6.18.60 x86_64`, 5.9 and 3.4 s), the device
ceiling, `SMOLVM_DATA_DIR`, `--state-dir` and both halves of the captured-output trap read as on
v1.38.3.

**Re-run on 2026-12-04 against v1.38.3** on the same host, twice: the preflight, the
checksum, the boot (6.3 and 5.9 s), the device
ceiling, `SMOLVM_DATA_DIR` and both halves of the captured-output trap read as on v1.38.2, and
`--state-dir`, not run before, puts state where the variable does (section 4).

**Re-run on 2026-12-02 against v1.38.2** on the same host, twice: the preflight, the checksum,
the boot (3.6 and 5.6 s) and the device ceiling confirmed. Two things differ from the v1.34.0 page. **State was moved** with
`SMOLVM_DATA_DIR` (section 4), which that page said could not be done, and **the captured-output
trap is narrower**: a PowerShell pipe returns, a `cmd /c` file redirect still blocks (section 5).
A `machine run` without `--net` still
stops at the pull with `Hint: networking is disabled`, while a machine created without `--net`
starts once the image is cached. The install step and the boot below are v1.39.0's; the other
transcripts are from the **2026-09-11 run against v1.14.6** on build 10.0.26200 UBR 9445, where
everything read the same apart from the version. The outputs are reproduced verbatim. Treat it as a record of a run, not as a promise about your host.

Not covered at all: Windows 10, Windows Server, non-admin users, WSL2 as a host.

`scripts/preflight.sh` reports `result=blocked` on Windows and points here. This packet ships no
PowerShell script, because a script nobody has executed is worse than a procedure somebody has.

## 1. Preflight, before anything is downloaded

All read-only.

```powershell
[Environment]::OSVersion
(Get-CimInstance Win32_OperatingSystem).Caption
Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform | Select-Object State
```

`State : Enabled` is the gate. The Windows Hypervisor Platform is available on Windows 11
**Home**, unlike Hyper-V: `Microsoft-Hyper-V-All` returned no state on the tested host while
`HypervisorPlatform` was `Enabled`. Enabling WHP is a system change and needs a reboot.

**Also check symlink creation before the first run.** The agent rootfs ships as a tarball on
Windows and its extraction drops symlinks silently without the privilege, after which the guest
cannot exec `/sbin/init` and the boot ends as `boot process exited (code 127)`. The tolerant
extraction path that lets a failed extraction be marked complete still exists at v1.14.6
(`src/agent/manager.rs`), so the check is worth making rather than discovering afterwards. The
re-run above was an elevated session with Developer Mode off, so it did not exercise the
unprivileged path either.

```powershell
# Either of these is enough. Developer Mode is the one a non-admin user can turn on.
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' `
  -Name AllowDevelopmentWithoutDevLicense -EA SilentlyContinue).AllowDevelopmentWithoutDevLicense
whoami /priv | Select-String SeCreateSymbolicLinkPrivilege
```

`1` from the first, or a line from the second, means extraction will keep its symlinks. Neither
was verified on an unprivileged shell: the tested host's SSH session was elevated and already
held `SeCreateSymbolicLinkPrivilege`, so 389 reparse points extracted cleanly there and the
unprivileged path could not be exercised.

## 2. Install from the zip

Windows does not use `install.sh`.

```powershell
$v = '1.39.0'   # the newest release; this is the one last verified here
Invoke-WebRequest -Uri "https://github.com/smol-machines/smolvm/releases/download/v$v/smolvm-$v-windows-x86_64.zip" -OutFile "$dir\smolvm.zip"
Invoke-WebRequest -Uri "https://github.com/smol-machines/smolvm/releases/download/v$v/checksums.sha256" -OutFile "$dir\checksums.sha256"
(Get-FileHash -Algorithm SHA256 -LiteralPath "$dir\smolvm.zip").Hash
Expand-Archive -LiteralPath "$dir\smolvm.zip" -DestinationPath "$dir\dist"
```

Observed on v1.39.0: 47546913 bytes, SHA256
`26e7c0a458a51193b77928d6a213caf5e8495f8a9341b147b72d5cb050c9cd0d`, matching the release
checksums exactly. The folder holds `smolvm.exe`, `krun.dll`, `libkrunfw.dll`,
`agent-rootfs.tar.gz`, the two 512 MiB disk templates and a `README.txt` whose "not yet supported
on Windows" line reads: GPU acceleration, branches without `--freeze-source`, `checkpoint --store`.

**The zip contains a nested versioned folder.** The exe is at
`dist\smolvm-$v-windows-x86_64\smolvm.exe`, not `dist\smolvm.exe`. A script that assumes the
flat layout fails here, and the failure looks like a bad download.

```powershell
& "$dir\dist\smolvm-$v-windows-x86_64\smolvm.exe" --version   # smolvm 1.39.0
```

## 3. Prove the boot

```powershell
& $exe machine run --net --image alpine -- sh -c "echo HELLO_FROM_WINDOWS; uname -srm"
```

Observed, including the image pull:

```
Starting ephemeral machine (vm-4b019158)...
Pulling image alpine... done.
HELLO_FROM_WINDOWS
Linux 6.18.60 x86_64
```

Native Windows runs x86_64 Linux guests. The guest kernel differs from the host, which is the
assertion that proves it is a VM.

## 4. State, and how to move it

smolvm writes to `%LOCALAPPDATA%\smolvm` (`server\`, `rootfs\`, `vms\`), and beside it to
`%LOCALAPPDATA%\smolvm-image-archives`, `smolvm-pack` and `smolvm-libs` once those paths are
used. Pointing `$env:LOCALAPPDATA` at a scratch directory changes nothing: smolvm resolves the
known folder through the Windows API, which ignores the variable, and from v1.38.2 to v1.39.0 the
scratch directory stayed empty.

**`SMOLVM_DATA_DIR` moves it, from v1.38.2.** Set to a directory, it becomes the root that stands
in for the profile. From v1.41.2 state lands in `<root>\smolvm`, and the image archives, the pack
cache and the stub libraries in `smolvm-image-archives`, `smolvm-pack` and `smolvm-libs` beside it.
Earlier releases put all four under `<root>\AppData\Local`, and a root that already holds
`AppData\Local\smolvm` keeps using it:

```powershell
$env:SMOLVM_DATA_DIR = "$dir\state"
& $exe machine run --net --image alpine -- sh -c "echo ROOTED_BOOT_OK; uname -r"
```

On v1.39.0 that boot took 6.0 and 4.1 s (7.1 and 4.4 s on v1.38.3, 4.6 to 5.7 s on v1.38.2), and
in each run under the
root a persistent machine started and ran
`exec`, a machine without `--net` started from a host-fetched image, and a packed stub ran. The
real profile was not written: its database's modification time and the three side directories'
were the same before and after, and a `machine list` without the variable showed no machines.
Removing the root removed the run.

`--state-dir <dir>` on a command does the same from v1.38.3. On v1.38.3 and v1.39.0, after `machine
create --state-dir <dir>`, a `machine list` without the flag showed no machines, and the machine
started in 9.8 and 8.2 s on v1.39.0 (8.6 and 7.8 s on v1.38.3) and ran `exec`. Pass the flag on every
command that touches that machine.

Either way, teardown removes the tree by hand: it reached **30762 MB** of apparent size in one
session, since each machine's storage and overlay images are sparse files with 20 GiB and 10 GiB
apparent size. See the `teardown` packet.

`machine list` is not read-only either: it creates the state directory and `server\smolvm.db`.

## 5. The trap that breaks every script: captured output never returns

`machine start` leaves the VM running as a background `smolvm.exe _boot-vm` child that inherits
the parent's stdout handle. Any caller that **captures** that output waits for the handle to
close, which happens only when the VM dies.

| invocation | result |
|---|---|
| `& $exe machine start --name X 2>&1 \| Out-String` | blocked after 90 s through v1.34.0; returned in 3.3 s on v1.38.2, in 5.1 and 4.3 s on v1.38.3, in 3.8 and 3.4 s on v1.39.0 |
| `cmd /c "smolvm.exe machine start ... > out.txt 2>&1"` | blocks, still on v1.39.0 at 90 s, though the file already shows `Machine 'X' running (PID ...)` |
| `Start-Process -RedirectStandardOutput out.txt -PassThru`, poll `HasExited` | returns in 1.3 s on v1.38.2, in 1.6 and 1.3 s on v1.38.3, in 1.3 and 1.0 s on v1.39.0 |

The command itself is fast and correct. The shell is what hangs, and since a file redirect still
does, keep to `Start-Process` for anything that starts a VM. The trap cost about an hour on the
tested host and produced two wrong conclusions before it was found: `machine branch` and
`machine checkpoint` both looked like indefinite hangs when the `machine start` before them was
what blocked, and neither had run at all.

The pattern that works:

```powershell
$p = Start-Process -FilePath $exe -ArgumentList @('machine','start','--name','X') `
     -RedirectStandardOutput out.txt -RedirectStandardError err.txt -WindowStyle Hidden -PassThru
while (-not $p.HasExited) { Start-Sleep -Milliseconds 400 }
Get-Content out.txt
```

One caveat on that pattern: `-ArgumentList` applies its own quoting and mangles nested shell
quoting such as `-- sh -c "echo $(id -un)"`. For `exec` commands containing quotes, `cmd /c` with
file redirection is correct and does not block, because `exec` leaves no new background VM.

## 6. When a boot fails, read the guest console before cleaning up

Since v1.14.0 the guest console is written to
`%LOCALAPPDATA%\smolvm\vms\<hash>\agent-console.log`, beside `agent-startup-error.log`. It holds
the real reason (`Couldn't execute '/sbin/init': ENOENT` when the rootfs extraction is broken)
while the CLI prints only `boot process exited (code 127)`. Nothing surfaces it for you.

**It exists only while the VM directory does**, so read it after the failure and before any
cleanup step removes the directory.

```powershell
Get-Content "$env:LOCALAPPDATA\smolvm\vms\<hash>\agent-console.log" -Tail 40
```

## 7. Other Windows behaviour worth knowing at install time

- **PowerShell turns the exe's stderr into error records.** A fully successful run prints
  `smolvm.exe : Starting ephemeral machine (...)` followed by `NativeCommandError`. The command
  succeeded and `$LASTEXITCODE` is 0. Do not set `$ErrorActionPreference = 'Stop'` around a
  smolvm call, and do not read red text as failure.
- **Device ceiling on WHP.** Through v1.22.2 four `-v` mounts booted and five failed with `no
  more IRQs are available`, and published ports added one network device however many there were,
  so four mounts plus two ports failed while two plus two booted. v1.23.0's libkrun gives x86_64
  guests IRQs 5 to 23 (#1521). On v1.39.0 and v1.38.3 five, eight and ten mounts, and eight mounts
  with two published ports, each booted with `--net` in both runs. On v1.38.2 the same, except that in its
  second run the ports case stopped at the image pull on Docker Hub's anonymous rate limit,
  `TOOMANYREQUESTS`, before any device was set up. v1.34.0 booted up to eight. The new ceiling was not
  searched for.
- **Without `--net`, create the machine rather than `run` it.** `machine run` without `--net`
  pulls in the guest and stops with `Hint: networking is disabled`, on v1.39.0 too, after 23 to
  25 s, even with the image already cached (#2469; #2524, open, would fetch it on the host). A
  machine made with `machine create` and no `--net` started in 3.8 and 2.9 s on v1.39.0 (4.1 and
  3.1 s on v1.38.3, 2.9 s on v1.38.2) and ran `exec`, once a `--net` run had pulled the image, and
  `%LOCALAPPDATA%\smolvm-image-archives` appeared at that start.
- **Path length was not a problem** in the paths this run exercised: a volume mount from a
  237-character directory worked and nothing broke approaching 260 characters.
- **The rest of the platform picture**, in the `dev-env`, `local-api` and `gpu-cuda` packets.
  `--net` gives a real `eth0` with inbound port-forwarding, and `--cuda` reaches a real NVIDIA
  GPU. Vulkan (`--gpu`) is accepted and silently does nothing.
