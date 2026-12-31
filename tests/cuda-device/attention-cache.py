"""Use an 8 GiB KV cache while a different VM is sleeping."""

import math
import time


def main():
    started = time.perf_counter()
    import torch

    loaded = time.perf_counter()
    torch.cuda.init()
    initialized = time.perf_counter()
    # 32 layers, keys and values, eight heads, 64K positions, 128 BF16 channels.
    cache = torch.zeros((32, 2, 8, 65536, 128), dtype=torch.bfloat16, device="cuda")
    cache[:, 0, :, -1, :].fill_(1)
    cache[:, 1, :, -1, :].fill_(2)
    query = torch.ones((1, 8, 1, 128), device="cuda", dtype=cache.dtype)
    torch.cuda.synchronize()
    filled = time.perf_counter()
    # Check the first and last layers and both sides of the 4 GiB offset.
    for layer in (0, 15, 16, 31):
        key, value = cache[layer]
        result = torch.nn.functional.scaled_dot_product_attention(query, key[None], value[None])
        # Only the last token has nonzero score and value.
        expected = 2 / (1 + 65535 * math.exp(-math.sqrt(128)))
        if not torch.allclose(result, torch.full_like(result, expected), atol=0.01):
            raise RuntimeError(f"attention mismatch at layer {layer}")
    checked = time.perf_counter()
    print("attention_ms",
          "torch", round((loaded - started) * 1000),
          "cuda", round((initialized - loaded) * 1000),
          "fill", round((filled - initialized) * 1000),
          "check", round((checked - filled) * 1000))
    time.sleep(1)  # Let the host sampler observe the resident allocation.
    if cache[-1, 1, 0, -1, -1].item() != 2:
        raise RuntimeError("lost cache contents")
    print("cache attention passed")


if __name__ == "__main__":
    main()
