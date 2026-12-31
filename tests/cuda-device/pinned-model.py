"""Time PyTorch's first pinned copy of a checkpoint and verify two round trips."""
import argparse
from pathlib import Path
from time import monotonic

import torch


def run(path):
    torch.set_num_threads(4)
    torch.cuda.init()
    size = path.stat().st_size
    if not size:
        raise ValueError("empty checkpoint")
    # Populate ordinary memory and allocate VRAM before starting the timer.
    source = torch.from_file(str(path), size=size, dtype=torch.uint8).clone()
    device = torch.empty_like(source, device="cuda")
    torch.cuda.synchronize()
    start = monotonic()
    buf = source.pin_memory()
    print("pin", size, monotonic() - start, flush=True)
    if not buf.is_pinned() or buf.data_ptr() == source.data_ptr():
        raise RuntimeError("expected an independent pinned copy")
    for _ in range(2):
        start = monotonic()
        device.copy_(buf, non_blocking=True)
        torch.cuda.synchronize()
        print("upload", monotonic() - start)
        buf.zero_()
        start = monotonic()
        buf.copy_(device, non_blocking=True)
        torch.cuda.synchronize()
        print("download", monotonic() - start)
        if not torch.equal(buf, source):
            raise RuntimeError("checkpoint changed during transfer")
    print("PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    run(parser.parse_args().checkpoint)
