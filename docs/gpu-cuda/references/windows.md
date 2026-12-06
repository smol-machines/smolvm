# CUDA on Windows

**Re-run on 2026-12-04 against smolvm v1.39.0** on Windows 11 Home build 10.0.26300 UBR 9974
x86_64 with an **NVIDIA GeForce RTX 4050 Laptop GPU** (driver 32.0.15.6626), in an elevated
session, twice: the probe at `--mem 6144`, the two absences and the Vulkan note reproduced, the
probe at 8192 passed both times, and the vector add passed both times; "On v1.39.0" below has the
detail. **Re-run on 2026-12-04 against v1.38.3** on the same host, twice, where the vector add
finished in one run of two; "On v1.38.3" below has the detail. **Re-run on 2026-12-02 against v1.38.2** on the same host, twice: the probe
at `--mem 6144`, the two absences, the vector add and the Vulkan note all reproduced, with two new
results in "On v1.38.2" below. **Run on 2026-10-03 against v1.22.2**
on build 10.0.26200 UBR 9457, where the same steps reproduced. The transcripts that follow are from the
**2026-09-11 run against v1.14.6** on build 10.0.26200.0 UBR 9445, where they read the same.

`--cuda` injects the same remoting shim as on Linux and the guest reaches the real device.
`$exe` is the path to `smolvm.exe` and `$probe` the packet's `scripts` folder.

```powershell
& $exe machine run --cuda --net --mem 6144 -v "${probe}:/probe:ro" --image python:3.12-slim -- python3 /probe/cuda-probe.py
```

This line ran as written on v1.39.0, in 7.9 s both times, on v1.38.3, in 9.7 and 7.9 s, and on v1.38.2, in 6.5 and 7.6 s, with the
output below.

Observed on v1.14.6, from the packet's own `scripts/cuda-probe.py`:

```
load_shim -> ok /opt/smolvm-cuda/libcuda.so.1
cuInit -> 0
cuDeviceGetCount -> 0 count = 1
cuDeviceGetName -> 0 name = NVIDIA GeForce RTX 4050 Laptop GPU
cuCtxCreate -> 0
cuMemGetInfo -> 0 total MiB = 6140
cuMemAlloc   -> 0
cuMemcpyHtoD -> 0
cuMemcpyDtoH -> 0
roundtrip first 16 bytes match: True
cuMemFree    -> 0
exit : 0
```

**The 1 MiB round trip is the assertion that matters**: the 16 marked bytes went to the device and
came back, so this is not a stub. The device name is the other one.

## On v1.39.0

- **At `--mem 8192` the probe passed in both runs**, in 7.8 and 7.3 s, as on v1.38.3.
- **The vector add passed in both runs**: 4096 sampled elements, 0 wrong, the kernel and
  synchronize in 11.1 and 3.0 ms. The stretch holding the 64 MiB device-to-host copy is still the
  slow part, 335 and 263 s, where the two host-to-device copies took 5.6 and 3.9 s; the whole run
  took 347 and 273 s.
- **A stub packed from a `--cuda` machine still does not reach the GPU**: without `--cuda` it
  prints the #2538 note, and with `--cuda` the probe fails with `libcuda.so.1: cannot open shared
  object file`, in 2 runs of 2, as on v1.38.3. Use `machine run --cuda` as above.

## On v1.38.3

- **At `--mem 8192` the probe passed in both runs**, in 9.1 and 7.6 s, where v1.38.2 hung in 2 of
  3. The line above keeps 6144 until 8192 has more runs behind it.
- **The vector add passed in one run of two, and is slower.** In the second run it read 4096
  sampled elements with 0 wrong and the kernel and synchronize in 4.5 ms, but the stretch holding
  the 64 MiB device-to-host copy took 279 s, and the whole run 289 s. The first run printed nothing
  before a 600 s cap ended it; `machine run` prints the guest's output when the command exits, so
  the cap lost whatever it had done. Three earlier ephemeral runs' `_boot-vm` processes were still
  alive seconds before it started; the second run waited for them to exit first.
- **A stub packed from a `--cuda` machine does not reach the GPU here.** Run without `--cuda`, it
  prints `note: this pack asks for CUDA; pass --cuda to give it the host's GPU`, since a pack's
  CUDA flag is now a request the user grants (#2538); run with `--cuda`, the probe still failed
  with `libcuda.so.1: cannot open shared object file`, in 2 runs of 2. v1.38.2, run once the same
  day, failed the same way with and without the flag. Use `machine run --cuda` as above.

## On v1.38.2

- **At `--mem 8192` the probe hung in 2 of 3 runs**, where `--mem 6144` passed every time. The
  first 8192 MiB run passed in 6.8 s; the next printed nothing for 30 minutes, its `_boot-vm`
  holding 8265 MB and one host core, the guest console ending at the container start; a retry
  printed nothing inside a 180 s cap. The host has 31.6 GB and the GPU 6 GiB. Keep to 6144 here,
  which is what the line above uses.
- **The vector add is slow to read back.** It passed (4096 sampled elements, 0 wrong, the kernel
  and synchronize in 4.2 to 5.3 ms), but the stretch holding the 64 MiB device-to-host copy took
  116 s, where the two 64 MiB host-to-device copies took 2.8 s together; the whole script ran in
  126 and 303 s, against 11.5 s on v1.34.0.
- `/dev/nvidia*` absent, no `nvidia-smi`, sixteen entries in `/opt/smolvm-cuda`, and Vulkan as
  below: `--gpu` accepted, no `/dev/dri`, zero `virtio_gpu` lines, `no device` on `alpine` and
  `vkCreateInstance ... -> -9` on `debian:trixie-slim`, in both runs.

## A real workload, and one that silently does nothing

On v1.22.2, from `python:3.12-slim` with no CUDA toolkit, through Python `ctypes` against
`/opt/smolvm-cuda/libcuda.so.1`: a PTX vector add (`.target sm_50`) over 16777216 elements ran in
10.7 ms including the synchronize, and every sampled element equalled the float32 sum computed on
the host. Compare in float32: at magnitudes around four million float32 spacing is 0.5, and a
double-precision expectation reports false mismatches.

`cublasSgemm_v2`, reached through the shim's `libcublas`, **returns 0 and does not write its
output.** With C preloaded to 5, `alpha=1`, `beta=2` and all-ones inputs, a 256 by 256 product
should read 266 and read 5.0, on v1.39.0, v1.38.3, v1.38.2 and v1.22.2 as on v1.14.3. Preload the output and pick a `beta` that
separates "computed", "beta only" and "untouched" before trusting any BLAS call here.

## The two absences are correct

In a `--cuda` guest on v1.14.6, `/opt/smolvm-cuda` holds sixteen entries including `libcuda.so.1`,
`libcudart*`, `libcublas*`, `libcudnn*` and `proto-hash`, while:

```
ls: cannot access '/dev/nvidia*': No such file or directory
nvidia-smi absent
```

Both absences are the documented remoting design, not a broken setup. The driver API is the check,
and the probe above is what runs it.

The shim is injected even in a non-CUDA image: on v1.14.6 `machine run --cuda --image alpine` still
shows `/opt/smolvm-cuda` populated in a plain `alpine` guest. It cannot be loaded there, because
the shim is glibc, which is the next note.

## Windows-specific notes

- **Use a glibc image.** The shim is glibc and an Alpine guest cannot load it. `python:3.12-slim`
  is small and already has Python.
- **Load the shim by absolute path**, `/opt/smolvm-cuda/libcuda.so.1`, rather than by soname.
- **Large CUDA images may not pull.** `nvidia/cuda:12.4.1-base-ubuntu22.04` failed after 582 s
  with `crane blob failed ... unexpected EOF` on this host's network. A transfer failure, not a
  CUDA one, but another reason to prefer a small image.
- **Do not capture `machine run` output in PowerShell.** See the `install` packet's Windows page.
- **Vulkan is a different story.** `machine run --gpu` boots and exits 0, and in the guest
  `/dev/dri` does not exist and `dmesg` has zero `virtio_gpu` lines. No error, no warning, no
  mention that the flag was dropped.
