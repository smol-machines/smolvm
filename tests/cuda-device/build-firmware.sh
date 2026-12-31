#!/usr/bin/env bash
# Build the GPU guest kernel without modifying the pinned submodule.
set -euo pipefail
cd "$(dirname "$0")"
: "${KRUNFW:=../../libkrunfw}"
: "${FW:?Set FW to a new absolute directory outside the source tree}"
[[ $(uname -sm) == 'Linux x86_64' && $EUID != 0 && $FW == /* ]]
pin=$(git rev-parse HEAD:libkrunfw)
mkdir -m 700 -- "$FW"
git -C "$KRUNFW" archive "$pin" | tar xf - -C "$FW"
kernel=$(awk '$1 == "KERNEL_VERSION" && $2 == "=" {print $3}' "$FW/Makefile")
[[ $kernel =~ ^linux-[0-9]+\.[0-9]+\.[0-9]+$ ]]
# libkrunfw verifies the tarball, applies its patches and prepares .config.
make -C "$FW" "$kernel"
for option in X86_64 INSTRUCTION_DECODER VIRTIO_VSOCKETS; do
    grep -Fxq "CONFIG_$option=y" "$FW/$kernel/.config" || {
        echo "Guest kernel requires CONFIG_$option=y" >&2
        exit 1
    }
done
drivers="$FW/$kernel/drivers/misc"
cp ../../crates/smol-nvidia/native/{smolnv.c,queries.h} "$drivers/"
printf '\nobj-y += smolnv.o\n' >>"$drivers/Makefile"
make -C "$FW" -j"${JOBS:-$(nproc)}" kernel.c
test -s "$drivers/smolnv.o"
# Include the guest protocol in the same shared object as the kernel bytes.
# Read the header copied into this build, even if the checkout has changed.
abi=$(awk '$1 == "#define" && $2 == "SMOLNV_ABI" { print $3 }' "$drivers/queries.h")
[[ $abi =~ ^[1-9][0-9]{0,2}$ && $abi -le 255 ]]
printf '\nunsigned char krunfw_nvidia_abi(void) { return %s; }\n' "$abi" >>"$FW/kernel.c"
# Link exactly the generated kernel bundle above, without regenerating it.
make -C "$FW" -o kernel.c
make -C "$FW" install DESTDIR="$FW/runtime" PREFIX=/
