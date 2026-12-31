---
name: gpu-cuda
description: Run trusted CUDA workloads on the experimental Linux x86-64 KVM device.
---

# CUDA inside a machine

1. Check the [prerequisites](../gpu.md#virtual-nvidia-device). Use a dedicated GPU.
2. Run `smolvm machine run --cuda -I nvidia/cuda:12.8.1-base-ubuntu22.04 -- nvidia-smi -L` with the standard Linux x86-64 package.
3. Verify an actual CUDA allocation and kernel result in the workload.
4. Save application state to disk. Delete the test VM when finished.
