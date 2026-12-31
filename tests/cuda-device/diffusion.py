"""Generate five deterministic images with a local Stable Diffusion 1.5 FP16 snapshot."""

import argparse
from pathlib import Path
import time

PROMPTS = [
    "a red sailboat on a turquoise lake surrounded by pine forests, watercolor landscape",
    "a ceramic teapot on a wooden table, soft light, still life photograph",
    "a tiny orange robot tending a rooftop vegetable garden, children's book illustration",
]
# Repeat the cold request once to check determinism and measure warm latency.
REQUESTS = [(0, 937), (0, 937), (1, 123), (2, 807), (0, 332)]


def generate(model, output):
    import torch
    from diffusers import StableDiffusionPipeline

    output.mkdir(parents=True, exist_ok=False)
    print("cuDNN", torch.backends.cudnn.version(), "GPU", torch.cuda.get_device_name())
    start = time.perf_counter()
    pipe = StableDiffusionPipeline.from_pretrained(
        model, variant="fp16", torch_dtype=torch.float16,
        local_files_only=True, use_safetensors=True,
    ).to("cuda")
    pipe.set_progress_bar_config(disable=True)
    torch.cuda.synchronize()
    print("load_s", time.perf_counter() - start)
    for index, (prompt, seed) in enumerate(REQUESTS):
        start = time.perf_counter()
        result = pipe(
            PROMPTS[prompt], height=512, width=512, num_inference_steps=20,
            generator=torch.Generator("cpu").manual_seed(seed),
        )
        torch.cuda.synchronize()
        print("request", index, "seconds", time.perf_counter() - start, flush=True)
        if result.nsfw_content_detected != [False]:
            raise RuntimeError("expected one image that passed the safety check")
        result.images[0].save(output / f"image-{index}.png")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    generate(args.model, args.output)
