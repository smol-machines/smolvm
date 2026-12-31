"""Check that CUDA OOM affects only the requesting allocation."""
import os
import socket


def child(pipe):
    import torch

    keep = torch.full((1 << 20,), 37, device="cuda", dtype=torch.uint8)
    allocation = torch.empty(1536 << 20, device="cuda", dtype=torch.uint8)
    allocation[0] = 71
    allocation[-1] = 93
    torch.cuda.synchronize()
    pipe.sendall(b"R")
    for _ in range(4):
        if pipe.recv(1) != b"C":
            raise RuntimeError("lost requester")
        if not keep.eq(37).all().item() or allocation[0].item() != 71 or allocation[-1].item() != 93:
            raise RuntimeError("worker data changed")
        pipe.sendall(b"K")
    if pipe.recv(1) != b"F":
        raise RuntimeError("expected release")


def run():
    parent, peer = socket.socketpair()
    pid = os.fork()
    if not pid:
        parent.close()
        child(peer)
        os._exit(0)
    peer.close()
    parent.settimeout(60)
    if parent.recv(1) != b"R":
        raise RuntimeError("pressure worker failed")
    import torch

    keep = torch.arange(1024, dtype=torch.int32, device="cuda")
    expected = keep.cpu()
    free, total = torch.cuda.mem_get_info()
    print("allocator", torch.cuda.memory.get_allocator_backend(), "free", free, "total", total, flush=True)
    size = 3 << 30
    demand = size if total <= (4 << 30) else max(32 << 30, 2 * total)
    for n in range(4):
        try:
            torch.empty(demand, device="cuda", dtype=torch.uint8)
        except torch.cuda.OutOfMemoryError:
            print("oom", n, flush=True)
        else:
            raise RuntimeError("expected refusal")
        if not torch.equal((keep + 1).cpu(), expected + 1):
            raise RuntimeError("requester data changed")
        parent.sendall(b"C")
        if parent.recv(1) != b"K":
            raise RuntimeError("pressure worker failed")
    parent.sendall(b"F")
    _, status = os.waitpid(pid, 0)
    if status:
        raise RuntimeError("pressure worker exit failed")
    parent.close()
    print("before trim", torch.cuda.mem_get_info(), flush=True)
    torch.cuda.synchronize()
    torch.cuda.empty_cache()
    print("after trim", torch.cuda.mem_get_info(), flush=True)
    data = torch.empty(size, device="cuda", dtype=torch.uint8)
    data.fill_(79)
    if data[0].item() != 79 or data[-1].item() != 79 or not torch.equal(keep.cpu(), expected):
        raise RuntimeError("retry corrupted data")
    print("allocation recovery passed", flush=True)


if __name__ == "__main__":
    run()
