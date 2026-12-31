# GPU Acceleration

smolvm exposes the host GPU to guests via **virtio-gpu / Venus** (Vulkan-over-virtio). Enable it with `--gpu` on `machine run` or `machine create`, or `gpu = true` in a Smolfile. Guest workloads see a real Vulkan device, which ANGLE can use as its WebGL and OpenGL ES backend; on Linux + Intel this renders as:

```
ANGLE (Intel, Vulkan 1.4 (Virtio-GPU Venus (Intel(R) UHD Graphics ...)), venus)
```

## Host requirements

**macOS**: virglrenderer and MoltenVK are bundled in the smolvm distribution. No extra installs needed.

**Linux**: virglrenderer is bundled in the smolvm distribution. The host needs only its GPU driver: a Vulkan driver, plus the libEGL, libgbm and libdrm that come with it.

| Distro | Packages |
|--------|----------|
| Debian/Ubuntu | `apt install mesa-vulkan-drivers libegl1 libgbm1` (or the NVIDIA driver packages) |
| Arch | `pacman -S mesa vulkan-radeon` (or `vulkan-intel`, or `nvidia-utils`) |

The bundled renderer is built by `scripts/build-virglrenderer-linux.sh` from a pinned upstream release plus the patches in `patches/virglrenderer-linux/`. A build of smolvm that does not carry it (a source build, the Nix flake) falls back to the host's `libvirglrenderer.so.1`, which must then be 1.2.0 or newer on an NVIDIA host: older render servers preload Vulkan in a way NVIDIA's driver rejects. The Nix flake does not put virglrenderer on the loader path; export `LD_LIBRARY_PATH` with the nixpkgs `virglrenderer` and `libepoxy` lib dirs (and `/run/opengl-driver/lib` on NixOS), see the [GPU page](https://smolmachines.com/docs/introduction/concepts/gpu).

An Intel GPU that does not share the CPU's cache (Core Ultra integrated graphics, Arc cards) needs a host kernel of 6.16 or newer: smolvm then has KVM apply the cache type the guest sets on mapped GPU memory. On an older kernel guest Vulkan on such a GPU hangs or reads stale data. Other GPUs are not affected.

**Windows**: not available (WHP); `--gpu` has no effect there.

## OpenGL in the guest

On a Linux host `--gpu` gives the guest Vulkan (Venus) and OpenGL (virgl), so a stock guest Mesa renders both on the host GPU. Guest Vulkan commands are executed in the separate `virgl_render_server` process; guest OpenGL commands are executed inside the VM process.

On a macOS host the guest gets Vulkan only: a guest that needs OpenGL or OpenGL ES runs it on top of the Vulkan device, with ANGLE (`--use-angle=vulkan`) or Mesa's Zink driver (`MESA_LOADER_DRIVER_OVERRIDE=zink`).

On an NVIDIA host, guest OpenGL cannot import a buffer made by another API (a Vulkan image, for one) unless the import names a non-linear format modifier; the import is dropped and the guest gets OpenGL errors for that buffer. NVIDIA's driver crashes on such an import otherwise.

## Usage

```bash
# CLI
smolvm machine run --net --gpu --image alpine -- sh -c '
  apk add --no-cache mesa-vulkan-virtio vulkan-loader vulkan-tools
  vulkaninfo --summary | grep deviceName
'
# → deviceName = Virtio-GPU Venus (Apple M1 Pro)

# Persistent GPU machine
smolvm machine create --name browser --gpu --gpu-vram 2048
smolvm machine start --name browser
smolvm machine exec --name browser -- \
  chromium --headless=new --no-sandbox --use-gl=angle --use-angle=vulkan \
    --screenshot=/tmp/out.png --window-size=1280,800 https://example.com

# Smolfile
# gpu = true
# gpu_vram = 2048   # MiB, default 4096
```

Nothing needs to set `VK_ICD_FILENAMES`: the guest's Mesa installs an ICD
manifest the Vulkan loader finds on its own, and on a glibc image smolvm also
bind-mounts its own Venus driver and points the loader at it. Set the variable
only to override that choice, and note the manifest name carries the
architecture (`virtio_icd.x86_64.json` / `virtio_icd.aarch64.json`), so a
hardcoded path is wrong on the other arch.

## Headless browser example

See [`examples/headless-browser/`](../examples/headless-browser/) for a working Chromium setup using ANGLE + Venus for hardware-accelerated WebGL inside a headless VM.

## Virtual NVIDIA device

On Linux x86-64 with KVM, the experimental [smol-nvidia device](../crates/smol-nvidia) runs NVIDIA userspace
libraries inside a VM. A guest kernel driver forwards device requests to a
broker dedicated to that VM. CUDA applications see NVIDIA character devices
and use the stock driver ABI. Vulkan still uses `--gpu`.

**Use a dedicated GPU and trusted workloads only.** The host
driver processes GPU commands. Do not offer this build to untrusted tenants.

Tested combinations are H100 SXM (PCI 2330) with 570.148.08 and RTX
5070 Ti with 620.85.02. The launcher rejects driver branches other than
R570 and R620, and R570 requires H100 SXM. Other cards and patch versions
on these branches have not been qualified. The H100 guest reports the
host ECC mode. CUDA multicast remains unsupported.

The standard Linux x86-64 package includes the virtual device, guest kernel
and broker. Run as an unprivileged user with KVM access on a single-GPU host
with the NVIDIA driver and `nvidia-smi` installed. On first use, smolvm stages
the matching driver libraries in your local data directory. CPU-only runs
skip this step.

```bash
smolvm machine run --cuda -I nvidia/cuda:12.8.1-base-ubuntu22.04 -- nvidia-smi -L
```

Use a trusted registry image, local rootfs or Docker save archive with `-I`.
The image USER or `--user` selects the workload identity. After a driver
update, restart the VM to stage the new libraries. For source builds and
explicit GPU selection see the [device guide](../tests/cuda-device/README.md#local-cli-integration).

For ONNX Runtime, install the matching CUDA runtime, cuBLAS and cuDNN
in the workload image. The guest loads the NVIDIA driver from the
read-only bundle. CUDA streams and cuDNN handles stay in the same
process. The old daemon library overrides have no effect. See the
[cuDNN stream check](../tests/cuda-device/README.md#onnx-runtime-image-inference).

To run a trusted project, use `smolvm machine run --cuda -s Smolfile`.
The [Smolfile](smolfile.md) can supply the image, arguments, user,
environment and mounts. GPU access requires the explicit CLI flag.

The VM defaults to a 6 GiB GPU allocation budget. Set `--cuda-vram-limit-mib`
to a multiple of 1024 between 1024 and 262144. This caps allocations without
reserving physical memory. Leave room for the driver and other workloads.

```bash
smolvm machine run --cuda -d --name inference --cuda-vram-limit-mib 8192 \
    -I /absolute/path/to/rootfs -- /bin/your-server
smolvm machine exec --name inference -- nvidia-smi -L
smolvm machine stop --name inference
smolvm machine start --name inference
smolvm machine delete -f --name inference
```

A cold start recreates the GPU context and runs the saved command again.
Save application state to disk before stopping. Live GPU checkpoint,
pause, branching, CUDA packs and device tensor handoff are unsupported.
