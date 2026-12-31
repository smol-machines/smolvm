"""Compare variable-batch MiniLM inference and CUDA graphs across GPU backends."""

import hashlib
import statistics
import sys
import time

import torch
from transformers import AutoModel

SHAPES = [(1, 32), (16, 128), (128, 512), (4, 32), (32, 384), (8, 256)]


@torch.inference_mode()
def run(path):
    torch.set_num_threads(1)
    model = AutoModel.from_pretrained(
        path, local_files_only=True, dtype=torch.float16, attn_implementation="sdpa"
    ).eval().cuda()

    def embed(tokens, mask, out=None):
        hidden = model(input_ids=tokens, attention_mask=mask).last_hidden_state
        return torch.mean(hidden[:, :-1], dim=1, out=out)

    print("allocator", torch.cuda.get_allocator_backend(), flush=True)
    stream = torch.cuda.Stream()
    stream.wait_stream(torch.cuda.current_stream())
    graphs = {}
    timings = {}
    with torch.cuda.stream(stream):
        for shape in SHAPES:
            rows, length = shape
            ids = torch.arange(rows * length).reshape(shape).remainder(30000).add_(100).cuda()
            inputs = (ids, ids + 1)
            # Supply the same padding mask during capture and eager execution.
            # Keep it alive alongside the graph input and output buffers.
            mask = torch.ones((rows, 1, 1, length), device="cuda", dtype=torch.bool)
            mask[..., -1] = False
            expected = [embed(x, mask).cpu() for x in inputs]
            if any(not result.isfinite().all() for result in expected) or torch.equal(*expected):
                raise RuntimeError(f"invalid reference for {shape}")
            for index, result in enumerate(expected):
                print("digest", rows, length, index, hashlib.sha256(result.numpy().tobytes()).hexdigest())
            fixed = ids.clone()
            # Own the output outside capture so teardown can free it normally.
            output = torch.empty_like(expected[0], device="cuda")
            graph = torch.cuda.CUDAGraph()
            with torch.cuda.graph(graph, stream=stream):
                embed(fixed, mask, out=output)
            graphs[shape] = graph, fixed, output, mask, inputs, expected

        for step in range(10):
            for shape, (graph, fixed, output, mask, inputs, expected) in graphs.items():
                index = step % 2
                for mode in ("eager", "graph"):
                    start = time.perf_counter_ns()
                    if mode == "graph":
                        fixed.copy_(inputs[index])
                        graph.replay()
                        result = output.cpu()
                    else:
                        result = embed(inputs[index], mask).cpu()
                    elapsed = (time.perf_counter_ns() - start) / 1e6
                    if not torch.equal(result, expected[index]):
                        raise RuntimeError(f"{mode} mismatch at step {step} for {shape}")
                    if step >= 2:
                        timings.setdefault((shape, mode), []).append(elapsed)
            if step == 5:
                torch.cuda.empty_cache()
                try:
                    torch.empty(32 << 30, device="cuda", dtype=torch.uint8)
                except torch.cuda.OutOfMemoryError:
                    print("allocation refused", flush=True)
                else:
                    raise RuntimeError("expected a device with less than 32 GiB available")

    stream.synchronize()
    for (shape, mode), samples in timings.items():
        print("median_ms", *shape, mode, round(statistics.median(samples), 3))
    print("batched inference passed")


if __name__ == "__main__":
    run(sys.argv[1])
