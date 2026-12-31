# smolvm NVIDIA preview 1

Run a CUDA image in a Linux x86-64 microVM. The guest uses NVIDIA user-space
libraries and a virtual device. A dedicated broker talks to the host driver.

Use trusted workloads on a dedicated test GPU. GPU commands reach the host
driver. This preview has not been reviewed for hostile tenants.

## Requirements

- Linux x86-64, glibc 2.39 or later, libbz2, KVM, Landlock ABI 3 and seccomp.
- A non-root account with access to /dev/kvm and the NVIDIA devices.
- A working nvidia-smi and host driver. Tested hardware combinations are
  RTX 5070 Ti with 620.85.02 and H100 SXM with 570.148.08.
- A trusted CUDA image compatible with that driver. The host needs no CUDA toolkit.

## First run

Extract the archive into a private directory. Run from inside the extracted directory.

```bash
./prepare-gpu
./check-gpu
```

This checks the GPU inside a disposable VM without a registry login.
To run a CUDA image from Docker Hub, use your usual registry credentials.

```bash
./smolvm machine run --cuda --cuda-vram-limit-mib 2048 \
  -I nvidia/cuda:12.8.1-base-ubuntu22.04 -- nvidia-smi -L
```

On a multi-GPU host, pass one full GPU UUID from nvidia-smi -L to
./prepare-gpu. Setup copies the matching driver files into the private
device directory. Keep that directory local. After upgrading drivers, stop
GPU VMs, move device aside, then run setup again.

Use ./smolvm for every command. Keep the installation path fixed for
detached machines. The wrapper uses separate XDG directories by default.
An explicit --state-dir or SMOLVM_DATA_DIR takes precedence.

Only one GPU is visible to each VM. The default allocation budget is 6 GiB.
Specify limits in whole GiB using multiples of 1024 MiB. A stop and start
relaunches the workload and discards GPU memory. Live GPU snapshots, branches,
pause, multicast and multi-GPU training are unsupported.

See docs/gpu.md and tests/cuda-device/README.md in the release source
for the device protocol, workloads and measurements.
