"""Run on each backend with separate private compiler caches and identical PyTorch."""

import os
import time

os.environ.setdefault("TORCHINDUCTOR_COMPILE_THREADS", "1")

import torch


def main():
    torch.manual_seed(4)
    print("training", torch.__version__, torch.cuda.get_device_name(), flush=True)
    model = torch.nn.Sequential(
        torch.nn.Linear(512, 2048), torch.nn.GELU(), torch.nn.Linear(2048, 512)
    ).cuda()
    inputs = torch.randn(1024, 512, device="cuda")
    optimizer = torch.optim.AdamW(model.parameters(), lr=1e-4, fused=True)

    @torch.compile(fullgraph=True)
    def loss(x):
        return (model(x) - x).square().mean()

    torch.cuda.synchronize()
    previous = float("inf")
    total = 0
    for steps in (1, 10, 100, 100, 100, 100):
        start = time.perf_counter()
        for _ in range(steps):
            optimizer.zero_grad(set_to_none=True)
            value = loss(inputs)
            value.backward()
            optimizer.step()
        torch.cuda.synchronize()
        elapsed = (time.perf_counter() - start) * 1000 / steps
        current = value.detach().item()
        total += steps
        if not 0 < current < previous:
            raise RuntimeError(f"Unexpected loss at step {total}: {current}")
        print(f"step {total} loss {current:.9g} ms {elapsed:.4f}", flush=True)
        previous = current
    if previous >= 0.05:
        raise RuntimeError("Training did not converge")


if __name__ == "__main__":
    main()
