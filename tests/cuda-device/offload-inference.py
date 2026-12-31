"""Compare resident MiniLM with Accelerate CPU offload on the same device."""

import hashlib
import statistics
import sys
import time

import torch
from accelerate import cpu_offload
from transformers import AutoModel


@torch.inference_mode()
def run(path):
    torch.set_num_threads(1)
    model = AutoModel.from_pretrained(
        path, local_files_only=True, dtype=torch.float16, attn_implementation="sdpa"
    ).eval().cuda()
    batches = {}
    for rows, length in [(1, 32), (16, 128), (32, 384)]:
        ids = torch.arange(rows * length).reshape(rows, length).remainder(30000).add_(100).cuda()
        inputs = (ids, ids + 1)
        expected = [model(t).last_hidden_state.cpu() for t in inputs]
        if torch.equal(*expected) or any(not x.isfinite().all() for x in expected):
            raise RuntimeError("invalid reference output")
        batches[rows, length] = inputs, expected
        for i, x in enumerate(expected):
            print("digest", rows, length, i, hashlib.sha256(x.numpy().tobytes()).hexdigest())

    for mode in ("resident", "offloaded"):
        if mode == "offloaded":
            model.cpu()
            weights = {k: v.pin_memory() for k, v in model.state_dict().items()}
            cpu_offload(model, execution_device=torch.device("cuda:0"), state_dict=weights)
        for shape, (inputs, expected) in batches.items():
            samples = []
            for step in range(10):
                index = step % 2
                torch.cuda.synchronize()
                start = time.perf_counter_ns()
                result = model(inputs[index]).last_hidden_state.cpu()
                elapsed = (time.perf_counter_ns() - start) / 1e6
                if not torch.equal(result, expected[index]):
                    raise RuntimeError(f"{mode} mismatch at step {step} for {shape}")
                if mode == "offloaded" and any(not p.is_meta for p in model.parameters()):
                    raise RuntimeError("weights still resident after offload")
                if step >= 2:
                    samples.append(elapsed)
            print("median_ms", *shape, mode, round(statistics.median(samples), 3), flush=True)
        allocated = torch.cuda.memory_allocated()
        print("allocated_bytes", mode, allocated)
        if mode == "resident":
            resident = allocated
        elif allocated >= resident:
            raise RuntimeError("offload did not reduce live GPU memory")
    print("offload inference passed")


if __name__ == "__main__":
    run(sys.argv[1])
