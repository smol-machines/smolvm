# Third-Party Notices

smolvm itself is licensed under the Apache License 2.0 (see `LICENSE`). Release
bundles also ship the following third-party libraries in `lib/`.

## libkrun

- **Shipped as:** `libkrun.so.2` (Linux), `libkrun.dylib` (macOS), `krun.dll` (Windows)
- **License:** Apache License 2.0
- **Source:** https://github.com/smol-machines/libkrun, our fork of https://github.com/containers/libkrun. The exact commit each bundled build came from is recorded in `lib/**/libkrun.provenance` and pinned as the `libkrun` submodule of this repository.
- **Copyright:** The libkrun Authors

## libkrunfw

- **Shipped as:** `libkrunfw.so.5` (Linux), `libkrunfw.5.dylib` (macOS), `libkrunfw.dll` (Windows)
- **License:** LGPL-2.1-only (library), GPL-2.0-only (the Linux kernel it bundles)
- **Source:** https://github.com/smol-machines/libkrunfw, our fork of https://github.com/containers/libkrunfw, pinned as the `libkrunfw` submodule of this repository. The kernel source and the patches applied to it are in that repository.
- **Copyright:** The libkrunfw Authors; the Linux kernel is copyright its contributors

The complete corresponding source for the libkrunfw library and the kernel it
bundles is the `libkrunfw` submodule commit pinned by the release tag you
downloaded. You may use, modify and redistribute it under the terms of
LGPL-2.1 and GPL-2.0; modified versions you distribute must be offered under
the same licenses.

## virglrenderer (macOS and Linux bundles)

- **Shipped as:** `libvirglrenderer.1.dylib` (macOS), `libvirglrenderer.so.1` and `virgl_render_server` (Linux)
- **License:** MIT
- **Source:** macOS: https://gitlab.freedesktop.org/slp/virglrenderer at tag `0.10.4e-krunkit`, with the patches in `patches/virglrenderer/` of this repository; built by `scripts/build-virglrenderer-macos.sh`. Linux: https://gitlab.freedesktop.org/virgl/virglrenderer at release `1.3.0`, with the patches in `patches/virglrenderer-linux/` of this repository; built by `scripts/build-virglrenderer-linux.sh`, which records the version in `lib/linux-*/virglrenderer.provenance`
- **Copyright:** The virglrenderer Authors

## MoltenVK (macOS bundles)

- **Shipped as:** `libMoltenVK.dylib`
- **License:** Apache License 2.0
- **Source:** https://github.com/KhronosGroup/MoltenVK
- **Copyright:** The Brenwill Workshop Ltd. and The Khronos Group Inc.

## libepoxy (macOS and Linux bundles)

- **Shipped as:** `libepoxy.0.dylib` (macOS), `libepoxy.so.0` (Linux)
- **License:** MIT
- **Source:** https://github.com/anholt/libepoxy; the Linux build is release `1.5.10`, built by `scripts/build-virglrenderer-linux.sh`
- **Copyright:** Intel Corporation and the libepoxy Authors

## Machine image (`agent-rootfs/`)

Release bundles also ship `agent-rootfs/`, the Alpine Linux image every machine
boots. Besides the binaries built from sources in this repository (the agent,
the CUDA guest runner and shims, the Rosetta wrapper), it carries the following.

### crun

- **Shipped as:** `/usr/bin/crun`, with libcrun and argp-standalone linked in statically; the patch applied to it is copied to `/usr/share/smolvm/crun/`
- **License:** GPL-2.0-or-later (crun), LGPL-2.1-or-later (libcrun), LGPL-2.0-or-later (argp-standalone)
- **Source:** https://github.com/containers/crun at release `1.31` (https://github.com/containers/crun/releases/download/1.31/crun-1.31.tar.gz), with `patches/crun/0001-watch-populated-cgroups-only.patch` of this repository; built by `scripts/build-crun.py` from the inputs pinned in `patches/crun/build-inputs.json`. argp-standalone is https://github.com/argp-standalone/argp-standalone at `1.5.0`, from Alpine's `argp-standalone-1.5.0-r1` package
- **Copyright:** Giuseppe Scrivano and the crun Authors

The complete corresponding source for crun is its 1.31 release tarball plus the
patch and build script above, as this repository holds them at the release tag
you downloaded.

### Vulkan guest driver (`/usr/local/lib/smolvm-vulkan/`)

- **Shipped as:** `libvulkan_virtio.so` and `virtio_icd.json` (Mesa's Venus driver), `loader/libvulkan.so.1` (the Vulkan loader), and the driver's library closure below
- **License:** Mesa: MIT, with some files under their own licenses (Mesa's `docs/license.rst`). Vulkan loader: Apache License 2.0
- **Source:** Mesa: https://archive.mesa3d.org/mesa-25.2.8.tar.xz (release `25.2.8`), with the three patches in `scripts/vulkan-guest-driver/` of this repository: two krunkit Venus patches (16 KiB aligned allocations, a silenced wait message) and Mesa commit `935c4ec39a30`; built by `scripts/build-vulkan-guest-driver.sh` and committed as `lib/vulkan-guest-driver/<arch>/`, whose `driver.provenance` records the version. Vulkan loader: https://github.com/KhronosGroup/Vulkan-Loader, release `1.4.304.0`, from AlmaLinux 9.6's `vulkan-loader-1.4.304.0-1.el9` package
- **Copyright:** Mesa: Google LLC (the Venus driver) and the other Mesa contributors. Vulkan loader: The Khronos Group Inc., Valve Corporation, LunarG, Inc. and others

The closure is AlmaLinux 9.6 packages, pinned by URL and sha256 in
`scripts/fetch-vulkan-guest-driver.sh`; their source packages are in the
AlmaLinux 9.6 vault, https://repo.almalinux.org/vault/9.6/. The script changes
only each library's RUNPATH, to `$ORIGIN`.

| Library | Version | License |
|---|---|---|
| libdrm | 2.4.123 | MIT |
| libxcb | 1.13.1 | MIT |
| libX11-xcb (libX11) | 1.7.0 | MIT |
| libxshmfence | 1.3 | the permission notice in its `COPYING` |
| libXau | 1.0.9 | the permission notice in its `COPYING` |
| libwayland-client (wayland) | 1.21.0 | MIT |
| expat | 2.5.0 | MIT |
| zlib | 1.2.11 | zlib License |
| zstd | 1.5.5 | BSD (`LICENSE`) or GPLv2 (`COPYING`), dual licensed |

### crane

- **Shipped as:** `/usr/local/bin/crane`
- **License:** Apache License 2.0. The binary also links the Go 1.26.10 standard library (BSD-3-Clause) and crane's Go module dependencies, each under its own license
- **Source:** https://github.com/google/go-containerregistry at release `v0.22.1`, built by `scripts/build-agent-rootfs.sh`
- **Copyright:** Google LLC

### Alpine Linux

Every other file is an Alpine Linux package, each under its own license: the
`3.24.3` minirootfs (busybox, musl and the rest of the base), upgraded to the
`v3.24` branch's current packages, and the packages `scripts/build-agent-rootfs.sh`
adds from that branch (`APK_PACKAGES`).
Their source is in Alpine's package repository, aports, branch `3.24-stable`:
https://gitlab.alpinelinux.org/alpine/aports.
