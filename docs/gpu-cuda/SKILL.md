---
name: gpu-cuda
description: Run trusted CUDA workloads on the experimental Linux x86-64 KVM device.
---

# CUDA inside a machine

1. Check the [prerequisites](../gpu.md#virtual-nvidia-device). Use a dedicated GPU.
2. Follow the [device setup](../../tests/cuda-device/README.md) to build the
   matching guest kernel, VMM, CLI and broker. Keep the local driver bundle
   on the host.
3. Run `tests/cuda-device/check-cli.sh` with the configured test runtime.
   Verify an actual CUDA allocation and kernel result in the workload.
4. Save any application state to disk. Delete the test VM when finished.
