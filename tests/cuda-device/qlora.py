"""Check NF4 adapter training and restart in separate GPU sandboxes."""

import argparse
from pathlib import Path
import statistics
import time

import bitsandbytes as bnb
import torch
from peft import (
    LoraConfig, get_peft_model, get_peft_model_state_dict,
    prepare_model_for_kbit_training, set_peft_model_state_dict,
)
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--paged", action="store_true",
                        help="Use paged AdamW8bit with down-projection adapters unless --wide is set")
    parser.add_argument("--wide", action="store_true",
                        help="Use rank 64 on all linear layers for either optimizer")
    args = parser.parse_args()
    torch.manual_seed(42)
    begin = time.perf_counter()
    quant = BitsAndBytesConfig(
        load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        args.model, local_files_only=True, device_map={"": 0}, dtype=torch.bfloat16,
        quantization_config=quant, attn_implementation="sdpa",
    )
    model.config.use_cache = False
    layers = [m for m in model.modules() if isinstance(m, bnb.nn.Linear4bit)]
    if not layers or not all(m.weight.is_cuda and m.weight.dtype == torch.uint8
                             and m.weight.quant_state.quant_type == "nf4"
                             and m.weight.quant_state.nested for m in layers):
        raise RuntimeError("expected nested NF4 weights on CUDA")
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=False)
    # bitsandbytes only pages states for tensors with at least 100,000 elements.
    rank, targets = (16, ["down_proj"]) if args.paged else (8, ["q_proj", "v_proj"])
    if args.wide:
        rank, targets = 64, "all-linear"
    model = get_peft_model(model, LoraConfig(
        r=rank, lora_alpha=2 * rank, target_modules=targets, task_type="CAUSAL_LM",
    )).train()
    trainable = []
    for name, param in model.named_parameters():
        if param.requires_grad:
            if "lora_" not in name or not param.is_cuda:
                raise RuntimeError(f"unexpected trainable parameter {name}")
            trainable.append(param)
    optimizer_type = bnb.optim.PagedAdamW8bit if args.paged else bnb.optim.AdamW8bit
    optimizer = optimizer_type(trainable, lr=0.001)
    tokenizer = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
    tokens = tokenizer(args.corpus.read_text(), truncation=True, max_length=1024)["input_ids"]
    data = torch.tensor(tokens, device="cuda").view(4, 2, 128)
    print("layers", len(layers), "trainable", sum(x.numel() for x in trainable),
          "load_s", round(time.perf_counter() - begin, 2), flush=True)

    def save(path, step):
        torch.save(dict(weights=get_peft_model_state_dict(model), step=step,
                        optimizer=optimizer.state_dict(), rng=torch.get_rng_state(),
                        gpu=torch.cuda.get_rng_state()), path)

    def load(path):
        return torch.load(path, map_location="cpu", weights_only=True)

    checkpoint = args.output / "step4.pt"
    expected = args.output / "step8.pt"
    start = 0
    if args.resume:
        state = load(checkpoint)
        set_peft_model_state_dict(model, state["weights"])
        optimizer.load_state_dict(state["optimizer"])
        torch.set_rng_state(state["rng"])
        torch.cuda.set_rng_state(state["gpu"])
        start = state["step"]
        if start != 4:
            raise RuntimeError("expected step 4")
    else:
        args.output.mkdir(parents=True, exist_ok=False)
    losses, times, phases = [], [], []
    for i in range(start, 8):
        begin = time.perf_counter()
        optimizer.zero_grad(set_to_none=True)
        batch = data[i % 4]
        loss = model(input_ids=batch, labels=batch).loss
        forward = time.perf_counter()
        loss.backward()
        backward = time.perf_counter()
        torch.nn.utils.clip_grad_norm_(trainable, 1.0, error_if_nonfinite=True)
        optimizer.step()
        updated = time.perf_counter()
        torch.cuda.synchronize()
        end = time.perf_counter()
        times.append((end - begin) * 1000)
        # Host call durations only. Extra device fences would change the workload.
        phases.append((forward - begin, backward - forward, updated - backward, end - updated))
        losses.append(loss.item())
        print("step", i + 1, "loss", losses[-1], "ms", round(times[-1], 2), flush=True)
        if i == 3:
            save(checkpoint, 4)
    if not any(s["state1"].dtype == torch.uint8 for s in optimizer.state.values()):
        raise RuntimeError("optimizer did not use 8-bit states")
    paged = sum(getattr(s["state1"], "is_paged", False) for s in optimizer.state.values())
    print("paged_parameters", paged)
    if args.paged and not args.resume and not paged:
        raise RuntimeError("no paged states allocated")
    if args.resume:
        reference = load(expected)
        torch.testing.assert_close(
            {key: tensor.cpu() for key, tensor in get_peft_model_state_dict(model).items()},
            reference["weights"], rtol=0, atol=0,
        )
        print("resume matched")
    else:
        if sum(losses[4:]) >= sum(losses[:4]):
            raise RuntimeError("second epoch did not improve")
        save(expected, 8)
        model.save_pretrained(args.output / "adapter", safe_serialization=True)
    labels = ("forward", "backward", "update", "sync")
    medians = (statistics.median(samples) * 1000 for samples in zip(*phases[1:]))
    print("warm_host_ms", *(f"{label}={ms:.2f}" for label, ms in zip(labels, medians)))
    print("warm_step_ms", round(statistics.median(times[1:]), 2),
          "peak_allocated_mib", round(torch.cuda.max_memory_allocated() / 2**20))


if __name__ == "__main__":
    main()
