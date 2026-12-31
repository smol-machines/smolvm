"""Verify vLLM level-2 sleep, weight reload and deterministic generation."""
import json
import sys
import time

from vllm import LLM, SamplingParams


def main(path):
    model = LLM(model=path, dtype="float16", max_model_len=1024, max_num_seqs=16,
                gpu_memory_utilization=0.75, kv_cache_memory_bytes=4 << 30,
                attention_backend="TRITON_ATTN", enable_sleep_mode=True,
                enforce_eager=True, enable_prefix_caching=False)
    params = SamplingParams(temperature=0, max_tokens=32, ignore_eos=True)
    prompts = ["The capital of France is", "Write a function to reverse a string:",
               "A short introduction to CUDA:", "What is a language model?"]

    def generate():
        results = model.generate(prompts, params, use_tqdm=False)
        ids = [list(r.outputs[0].token_ids) for r in results]
        if len(ids) != len(prompts) or any(len(row) != 32 for row in ids):
            raise RuntimeError("incomplete generation")
        return ids

    expected = generate()
    print("reference", json.dumps(expected), flush=True)
    for cycle in range(3):
        start = time.perf_counter()
        model.sleep(level=2)
        slept = time.perf_counter()
        model.wake_up(tags=["weights"])
        model.collective_rpc("reload_weights")
        loaded = time.perf_counter()
        model.wake_up(tags=["kv_cache"])
        awake = time.perf_counter()
        if generate() != expected:
            raise RuntimeError(f"generation changed after cycle {cycle}")
        print("cycle", cycle, "sleep_ms", round(1000*(slept-start), 2),
              "reload_ms", round(1000*(loaded-slept), 2),
              "cache_ms", round(1000*(awake-loaded), 2), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
