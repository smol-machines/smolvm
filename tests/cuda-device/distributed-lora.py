"""Fine-tune a local causal LM with NCCL DDP and verify restart in a new sandbox."""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
from statistics import median
import tempfile
import time

started = time.perf_counter()


def mark(label):
    print(f"{label}_s={time.perf_counter() - started:.3f}", flush=True)


import torch
import torch.distributed as dist
from peft import LoraConfig, get_peft_model
from torch.nn.parallel import DistributedDataParallel
from transformers import AutoModelForCausalLM, AutoTokenizer


def train(args, local):
    mark("process_group")
    torch.manual_seed(42)
    rank = dist.get_rank()
    world = dist.get_world_size()
    tokens = AutoTokenizer.from_pretrained(args.model, local_files_only=True)(
        args.corpus.read_text(), return_tensors="pt"
    ).input_ids.flatten()
    data = tokens[:2048].reshape(8, 2, 128).to(local)
    mark("tokens")
    base = AutoModelForCausalLM.from_pretrained(
        args.model, local_files_only=True, device_map={"": local},
        dtype=torch.bfloat16, attn_implementation="sdpa",
    )
    torch.cuda.synchronize()
    mark("weights")
    base.config.use_cache = False
    adapter = get_peft_model(base, LoraConfig(
        r=8, lora_alpha=16, target_modules=["q_proj", "v_proj"], task_type="CAUSAL_LM",
    )).train()
    model = DistributedDataParallel(adapter, device_ids=[local], gradient_as_bucket_view=True)
    params = {name: p for name, p in adapter.named_parameters() if p.requires_grad}
    if not params or any("lora_" not in key for key in params):
        raise RuntimeError("expected only LoRA weights")
    optimizer = torch.optim.AdamW(params.values(), lr=0.001, fused=True)

    def state():
        return {"weights": {k: v.detach().cpu() for k, v in params.items()},
                "optimizer": optimizer.state_dict()}

    def load(step):
        return torch.load(args.output / f"{step}.pt", map_location="cpu", weights_only=True)

    if args.resume:
        saved = load(4)
        with torch.no_grad():
            for k, v in params.items():
                v.copy_(saved["weights"][k])
        optimizer.load_state_dict(saved["optimizer"])
    elif rank == 0:
        args.output.mkdir(parents=True, exist_ok=False)
    dist.barrier(device_ids=[local])
    torch.cuda.synchronize()
    mark("ready")
    times = []
    for step in range(4 if args.resume else 0, 8):
        start = time.perf_counter()
        optimizer.zero_grad(set_to_none=True)
        for i in range(2):
            batch = data[(step * world + rank) % 8, i : i + 1]
            with model.no_sync() if i == 0 else nullcontext():
                loss = model(input_ids=batch, labels=batch).loss
                (loss / 2).backward()
        torch.nn.utils.clip_grad_norm_(params.values(), 1.0, error_if_nonfinite=True)
        optimizer.step()
        torch.cuda.synchronize()
        times.append(1000 * (time.perf_counter() - start))
        if len(times) == 1:
            mark("first_step")
        print(rank, step + 1, loss.item(), round(times[-1], 2), flush=True)
        if rank == 0 and not args.resume and step in (3, 7):
            torch.save(state(), args.output / f"{step + 1}.pt")
    if args.resume:
        torch.testing.assert_close(state(), load(8), check_device=False, rtol=0, atol=0)
    mark("verified")
    print(f"rank={rank} world={world} resume={args.resume} median_ms={median(times[1:]):.2f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    mark("imports")
    local = int(os.environ.get("LOCAL_RANK", "0"))
    torch.cuda.set_device(local)
    with tempfile.TemporaryDirectory() as directory:
        options = {} if "RANK" in os.environ else dict(
            init_method=f"file://{directory}/store", rank=0, world_size=1
        )
        dist.init_process_group("nccl", **options)
        try:
            train(args, local)
        finally:
            dist.destroy_process_group()
