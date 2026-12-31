"""Compile a standalone Triton RMSNorm kernel and verify it against the CPU."""

import hashlib
import os
import time

import torch
import triton
import triton.language as tl


@triton.jit
def normalize(x, w, out, width: tl.constexpr):
    column = tl.arange(0, width)
    index = tl.program_id(0) * width + column
    row = tl.load(x + index).to(tl.float32)
    scale = tl.rsqrt(tl.sum(row * row, axis=0) / width + 1.0e-6)
    tl.store(out + index, row * scale * tl.load(w + column).to(tl.float32))


def main():
    print("triton_home", os.environ.get("TRITON_HOME"), flush=True)
    torch.manual_seed(123)
    x = torch.randn(1024, 4096, dtype=torch.bfloat16)
    w = torch.randn(4096, dtype=torch.bfloat16)
    scale = torch.rsqrt(x.float().square().mean(-1, keepdim=True) + 1.0e-6)
    expected = (x.float() * scale * w.float()).to(x.dtype)
    x, w = x.cuda(), w.cuda()
    out = torch.empty_like(x)
    torch.cuda.synchronize()
    for count in (1, 300):
        start = time.perf_counter()
        for _ in range(count):
            normalize[(x.shape[0],)](x, w, out, x.shape[1])
        torch.cuda.synchronize()
        elapsed = time.perf_counter() - start
        result = out.cpu()
        torch.testing.assert_close(result, expected)
        digest = hashlib.sha256(result.view(torch.uint8).numpy()).hexdigest()
        print("launches", count, "mean_us", round(1e6 * elapsed / count, 3), digest)


if __name__ == "__main__":
    main()
