"""Run MiniLM inference across eight GPU worker exits on a dedicated test GPU."""

import ctypes
import hashlib
import os
from pathlib import Path
import signal
import socket
import statistics
import sys
import time


def pressure_worker(pipe):
    import torch

    device = torch.empty(4 << 30, dtype=torch.uint8, device="cuda")
    device[0] = 43
    cuda = ctypes.CDLL("libcuda.so.1")
    ptr = ctypes.c_void_p()
    status = cuda.cuMemAllocManaged(ctypes.byref(ptr), ctypes.c_size_t(1 << 30), 1)
    if status or not ptr.value:
        raise RuntimeError(f"managed allocation failed {status}")
    marker = ctypes.c_uint32.from_address(ptr.value)
    marker.value = 42
    try:
        size = max(32 << 30, 2 * torch.cuda.get_device_properties(0).total_memory)
        torch.empty(size, dtype=torch.uint8, device="cuda")
    except torch.cuda.OutOfMemoryError:
        pass
    else:
        raise RuntimeError("expected allocation refusal")
    if device[0].item() != 43 or marker.value != 42:
        raise RuntimeError("buffer changed after allocation refusal")
    pipe.sendall(b"R")
    if pipe.recv(1) != b"F" or cuda.cuMemFree_v2(ptr):
        raise RuntimeError("managed release failed")


def standby_workers():
    # Fork before importing torch. Only one child at a time initializes CUDA.
    workers = []
    for _ in range(8):
        parent, child = socket.socketpair()
        pid = os.fork()
        if not pid:
            parent.close()
            for _, other in workers:
                other.close()
            if child.recv(1) == b"S":
                pressure_worker(child)
            os._exit(0)
        child.close()
        parent.settimeout(60)
        workers.append((pid, parent))
    return workers


def wait_marker(path):
    deadline = time.monotonic() + 90
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(f"waiting for {path}")
        time.sleep(0.001)


def start_worker(pipe):
    pipe.sendall(b"S")
    if pipe.recv(1) != b"R":
        raise RuntimeError("pressure worker failed")


def stop_worker(index, pid, pipe):
    if index % 2 == 0:
        os.kill(pid, signal.SIGKILL)
    else:
        pipe.sendall(b"F")


def verify_exit(index, status):
    if os.waitstatus_to_exitcode(status) != (-signal.SIGKILL if index % 2 == 0 else 0):
        raise RuntimeError("unexpected pressure worker exit")


def pressure_vm(sync):
    for index, (pid, pipe) in enumerate(standby_workers()):
        wait_marker(sync / f"start-{index}")
        start_worker(pipe)
        (sync / f"ready-{index}").touch(exist_ok=False)
        wait_marker(sync / f"stop-{index}")
        start = time.perf_counter()
        stop_worker(index, pid, pipe)
        _, status = os.waitpid(pid, 0)
        elapsed = time.perf_counter() - start
        pipe.close()
        verify_exit(index, status)
        # Publish only after waitpid and exit status validation.
        temp = sync / f"elapsed-{index}"
        temp.write_text(f"{1000 * elapsed:.2f}")
        temp.rename(sync / f"done-{index}")


def main(model_path, sync=None):
    workers = standby_workers() if sync is None else []
    import torch
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    model = AutoModel.from_pretrained(
        model_path, local_files_only=True, dtype=torch.float16, attn_implementation="sdpa"
    ).eval().cuda()
    texts = ["How do I install smolvm on Debian?", "How can I connect a serial device?"]
    batch = tokenizer(texts * 4, padding=True, return_tensors="pt").to("cuda")

    @torch.inference_mode()
    def infer():
        return model(**batch).last_hidden_state.cpu()

    expected = infer()
    if not torch.isfinite(expected).all():
        raise RuntimeError("non-finite reference")
    print("digest", hashlib.sha256(expected.numpy().tobytes()).hexdigest(), flush=True)

    def serve(phase, pid=None):
        times = []
        status = None
        begin = time.perf_counter()
        for _ in range(64):
            start = time.perf_counter()
            result = infer()
            times.append(1000 * (time.perf_counter() - start))
            if not torch.equal(result, expected):
                raise RuntimeError("inference changed during worker turnover")
            if pid and status is None:
                exited, code = os.waitpid(pid, os.WNOHANG)
                if exited:
                    status = code
                    print("observed_exit_ms", round(1000 * (time.perf_counter() - begin), 2))
        print("served", phase, len(times), "median_ms", round(statistics.median(times), 3),
              "max_ms", round(max(times), 3), flush=True)
        if pid and status is None:
            _, status = os.waitpid(pid, 0)
            print("observed_exit_ms", round(1000 * (time.perf_counter() - begin), 2))
        return status

    serve("alone")
    for index in range(8):
        phase = "killed" if index % 2 == 0 else "released"
        if sync is None:
            pid, pipe = workers[index]
            start_worker(pipe)
            serve("loaded")
            stop_worker(index, pid, pipe)
            status = serve(phase, pid)
            pipe.close()
            verify_exit(index, status)
        else:
            (sync / f"start-{index}").touch(exist_ok=False)
            wait_marker(sync / f"ready-{index}")
            serve("loaded")
            (sync / f"stop-{index}").touch(exist_ok=False)
            serve(phase)
            # Never wait here. A late exit invalidates the timing sample.
            elapsed = (sync / f"done-{index}").read_text()
            print("observed_exit_ms", float(elapsed), flush=True)
    serve("recovered")
    print("worker recovery passed")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        main(sys.argv[1])
    elif len(sys.argv) == 4 and sys.argv[2] == "pressure":
        pressure_vm(Path(sys.argv[3]))
    elif len(sys.argv) == 4 and sys.argv[2] == "inference":
        main(sys.argv[1], Path(sys.argv[3]))
    else:
        raise SystemExit("usage: worker-recovery.py MODEL [pressure|inference SHARED_DIR]")
