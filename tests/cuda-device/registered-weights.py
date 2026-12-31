"""Stream FP16 weight matrices from disjoint CUDA host registrations."""
import argparse
import statistics
import time

import torch


@torch.inference_mode()
def run(count):
    torch.set_num_threads(1)
    torch.cuda.init()
    api = torch.cuda.cudart()
    shape = (256, 512)
    # A single CPU tensor, with an extra page separating the registrations.
    storage = torch.empty((count, shape[0] * shape[1] + 2048), dtype=torch.float16)
    weights = storage[:, :-2048].view(count, *shape)
    source = list(weights.unbind())
    for i, matrix in enumerate(source):
        matrix.fill_(i % 11 + 1)
    x = torch.ones(shape[1], device="cuda", dtype=torch.float16)
    staging = torch.empty(shape, device="cuda", dtype=torch.float16)
    result = torch.empty((count, shape[0]), device="cuda", dtype=torch.float16)
    targets = list(result.unbind())
    expected = (torch.arange(count) % 11 + 1).mul(shape[1]).half()
    registered = []
    try:
        start = time.perf_counter()
        for matrix in source:
            addr = matrix.data_ptr()
            torch.cuda.check_error(api.cudaHostRegister(addr, matrix.nbytes, 0))
            registered.append(addr)
        print("registered", count, "seconds", time.perf_counter() - start, flush=True)
        times = []
        for step in range(6):
            torch.cuda.synchronize()
            start = time.perf_counter()
            for matrix, target in zip(source, targets):
                staging.copy_(matrix, non_blocking=True)
                torch.mv(staging, x, out=target)
            torch.cuda.synchronize()
            times.append(1000 * (time.perf_counter() - start))
            if not torch.equal(result.cpu(), expected[:, None].expand(-1, shape[0])):
                raise RuntimeError("matrix output mismatch")
        print("median_ms", statistics.median(times[1:]), flush=True)
    finally:
        print("unregistering", len(registered), flush=True)
        for addr in reversed(registered):
            torch.cuda.check_error(api.cudaHostUnregister(addr))
    print("PASS", count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("count", type=int, choices=[512, 1152])
    run(parser.parse_args().count)
