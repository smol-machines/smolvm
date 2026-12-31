"""Run unchanged in a guest and under nvproxy with PyTorch's default allocator."""

import statistics
import sys
import time
from multiprocessing.reduction import ForkingPickler

import torch
import torch.multiprocessing as mp

WARMUP = 10
ROUNDS = 80
PHASES = ("reopen", "retain", "reopen-after-release")
now = time.perf_counter_ns


def worker(pipe, increment):
    with pipe:
        for step in range(1, ROUNDS * len(PHASES) + 1):
            message = pipe.recv_bytes()
            start = now()
            view = ForkingPickler.loads(message)
            imported = now()
            # A live view lets PyTorch reuse the mapping. Drop it before the
            # final phase to exercise teardown and fresh imports again.
            if step == ROUNDS + 1:
                retained = view
            view.add_(increment)
            torch.cuda.synchronize()
            if view[-1].item() != step * increment:
                raise RuntimeError(f"worker {increment} read stale data at step {step}")
            updated = now()
            del view
            if step == 2 * ROUNDS:
                del retained
            pipe.send((start, imported, updated, now()))


def run(count):
    ctx = mp.get_context("spawn")
    links = []
    samples = []
    try:
        for index in range(count):
            parent, child = ctx.Pipe()
            process = ctx.Process(target=worker, args=(child, index + 1))
            process.start()
            child.close()
            links.append((parent, process))

        data = torch.zeros((count, 4 * 1024 * 1024), device="cuda")
        increments = torch.arange(1, count + 1, device="cuda")[:, None]
        for step in range(1, ROUNDS * len(PHASES) + 1):
            start = now()
            for index, (pipe, _) in enumerate(links):
                pipe.send_bytes(ForkingPickler.dumps(data[index, 1:]))
            dispatched = now()
            timings = []
            for pipe, process in links:
                if not pipe.poll(60):
                    raise TimeoutError(f"worker {process.pid} stalled at step {step}")
                timings.append(pipe.recv())
            returned = now()
            if data[:, 0].any() or not (data[:, 1:] == increments * step).all():
                raise RuntimeError(f"incorrect slice or guard at step {step}")
            if (step - 1) % ROUNDS >= WARMUP:
                verified = now()
                # Workers share the same monotonic clock. Follow one actual
                # last finisher instead of summing independent stage maxima.
                began, imported, updated, finished = max(timings, key=lambda t: t[3])
                stages = [(b - a, c - b, d - c) for a, b, c, d in timings]
                samples.append((returned - start, verified - start,
                                *map(statistics.median, zip(*stages)), dispatched - start,
                                began - start, imported - began, updated - imported,
                                finished - updated, returned - finished))
            if step % ROUNDS == 0:
                report(count, PHASES[step // ROUNDS - 1], samples)
                samples.clear()
    finally:
        for pipe, process in links:
            pipe.close()
            process.join(8)
            if process.is_alive():
                process.kill()
                process.join()
    if any(process.exitcode for _, process in links):
        raise RuntimeError("worker failed on shutdown")
    del data
    torch.cuda.ipc_collect()


def report(count, phase, samples):
    print(f"workers={count} phase={phase} rounds={len(samples)}", flush=True)
    names = ("round", "verified", "import", "update", "release", "dispatch",
             "last_start", "last_import", "last_update", "last_release", "collect")
    for name, column in zip(names, zip(*samples), strict=True):
        p95 = statistics.quantiles(column, n=20, method="inclusive")[-1]
        print(f"{name} median_us={statistics.median(column) / 1000:.1f} "
              f"p95_us={p95 / 1000:.1f}", flush=True)


if __name__ == "__main__":
    for workers in (map(int, sys.argv[1:]) if sys.argv[1:] else (1, 7)):
        if workers < 1:
            raise ValueError("expected a positive worker count")
        run(workers)
    print("tensor IPC passed")
