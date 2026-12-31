"""Check FP16 causal attention forward and backward against a CPU reference."""

import hashlib
import statistics
import time

import torch
from torch.nn.functional import scaled_dot_product_attention as sdpa


def check(length):
    cpu = torch.randn(3, 2, 8, length, 64).half().float().requires_grad_(True)
    reference = sdpa(*cpu.unbind(), is_causal=True)
    gradient = torch.randn_like(reference).half()
    reference.backward(gradient.float())

    dense = cpu.detach().half().cuda().requires_grad_(True)
    output = sdpa(*dense.unbind(), is_causal=True)
    print(length, type(output.grad_fn).__name__, flush=True)
    output.backward(gradient.cuda())
    for label, real, expected in (("output", output, reference), ("grad", dense.grad, cpu.grad)):
        actual = real.detach().cpu().float()
        error = (actual - expected.detach()).abs().max().item()
        torch.testing.assert_close(actual, expected.detach(), rtol=0.02, atol=0.006)
        print(label, error, hashlib.sha256(actual.numpy().tobytes()).hexdigest(), flush=True)

    # Time only forward passes. Drop the first batch to warm the backend.
    args = dense.detach().unbind()
    times = []
    for _ in range(6):
        torch.cuda.synchronize()
        start = time.perf_counter()
        for _ in range(100):
            sdpa(*args, is_causal=True)
        torch.cuda.synchronize()
        times.append((time.perf_counter() - start) * 1e6 / 100)
    print("attention_us", length, round(statistics.median(times[1:]), 3), flush=True)


if __name__ == "__main__":
    torch.set_num_threads(2)
    torch.manual_seed(1)
    torch.use_deterministic_algorithms(True)
    print(torch.__version__, torch.cuda.get_device_name(), torch.cuda.mem_get_info(), flush=True)
    for size in (512, 2048):
        check(size)
