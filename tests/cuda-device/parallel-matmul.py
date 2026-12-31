"""Time synchronized FP32 work across fresh processes on a dedicated GPU."""

import argparse
import os
import statistics
import subprocess
import sys
import time


def worker(index, pools):
    import torch

    torch.set_num_threads(1)
    if pools and torch.cuda.memory.get_allocator_backend() != "cudaMallocAsync":
        raise RuntimeError("expected CUDA stream-ordered allocation")
    size = 512 if pools else 1024
    value = index + 1 if pools else 1
    a = torch.full((size, size), float(value), device="cuda")
    b = torch.empty_like(a)
    torch.mm(a, a, out=b)
    torch.cuda.synchronize()
    print("ready", flush=True)
    for line in sys.stdin:
        if line != "run\n":
            raise RuntimeError("unexpected command")
        start = time.monotonic_ns()
        if pools:
            for _ in range(64):
                b = torch.relu(a @ a)
        else:
            for _ in range(256):
                torch.mm(a, a, out=b)
        torch.cuda.synchronize()
        finish = time.monotonic_ns()
        if not torch.all(b == size * value * value).item():
            raise RuntimeError("matrix mismatch")
        if pools:
            del b
            torch.cuda.empty_cache()
        print(start, finish, flush=True)


def run(pools, count):
    env = dict(os.environ, OMP_NUM_THREADS="1")
    if pools:
        env["PYTORCH_ALLOC_CONF"] = "backend:cudaMallocAsync"
    jobs = []
    times = []
    try:
        for i in range(count):
            jobs.append(subprocess.Popen(
                [sys.executable, *sys.orig_argv[1:sys.orig_argv.index(sys.argv[0])], __file__,
                 "worker", str(i), *(["--async-pools"] if pools else [])],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                env=env))
        for job in jobs:
            if job.stdout.readline() != "ready\n":
                raise RuntimeError("worker failed to initialize")
        for _ in range(12 if pools else 6):
            for job in jobs:
                job.stdin.write("run\n")
                job.stdin.flush()
            results = [tuple(map(int, job.stdout.readline().split())) for job in jobs]
            if any(len(pair) != 2 or pair[1] <= pair[0] for pair in results):
                raise RuntimeError("worker failed to finish")
            elapsed = max(end for _, end in results) - min(start for start, _ in results)
            times.append(round(elapsed / 1e6, 2))
    finally:
        for job in jobs:
            job.stdin.close()
        exits = [job.wait() for job in jobs]
    if any(exits):
        raise RuntimeError(f"worker exits {exits}")
    print("workers", count, "rounds_ms", times, "median_ms", statistics.median(times[1:]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["worker"]:
        worker(int(sys.argv[2]), sys.argv[3:] == ["--async-pools"])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--async-pools", action="store_true")
        parser.add_argument("--workers", type=int, choices=range(1, 25))
        args = parser.parse_args()
        run(args.async_pools, args.workers or (16 if args.async_pools else 8))
