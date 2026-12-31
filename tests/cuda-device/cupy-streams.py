"""Process simulated sensor frames on two nonblocking CuPy streams."""
import argparse
import time

import cupy as cp
import numpy as np


def pinned(shape):
    buf = cp.cuda.alloc_pinned_memory(int(np.prod(shape)) * 4)
    return np.ndarray(shape, dtype=np.float32, buffer=buf)


def run(output):
    print("CuPy", cp.__version__, cp.cuda.runtime.getDeviceProperties(0)["name"])
    frames, channels, samples = 16, 512, 4096
    inputs = pinned((frames, channels, samples))
    outputs = pinned((frames, channels))
    rng = np.random.default_rng(71)
    rng.standard_normal(inputs.shape, dtype=np.float32, out=inputs)
    streams = [cp.cuda.Stream(non_blocking=True) for _ in range(2)]
    buffers = [cp.empty((channels, samples), dtype=cp.float32) for _ in streams]
    cp.cuda.Device().synchronize()
    expected = []
    for frame in inputs:
        spectrum = np.fft.rfft(frame, axis=1)
        expected.append(np.square(np.abs(spectrum[:, 64:512])).mean(axis=1))
    expected = np.asarray(expected)
    timings = []
    for i in range(101):
        outputs.fill(np.nan)
        completed = [[], []]
        # A stale frame or callback from an earlier round must fail.
        order = np.roll(np.arange(frames), i)
        start = time.perf_counter()
        for j in range(frames):
            lane = j % len(streams)
            stream = streams[lane]
            buf = buffers[lane]
            with stream:
                buf.set(inputs[order[j]], stream=stream)
                spectrum = cp.fft.rfft(buf, axis=1)
                power = cp.square(cp.abs(spectrum[:, 64:512])).mean(axis=1)
                power.get(out=outputs[j], stream=stream, blocking=False)
                stream.launch_host_func(completed[lane].append, (i, j))
        for stream in streams:
            stream.synchronize()
        timings.append((time.perf_counter() - start) * 1000)
        for lane, events in enumerate(completed):
            if events != [(i, j) for j in range(lane, frames, len(streams))]:
                raise RuntimeError(f"unexpected callback order on stream {lane}: {events}")
        np.testing.assert_allclose(outputs, expected[order], rtol=2e-5, atol=1e-4)
    print("first_ms", round(timings[0], 3), "median_ms", round(np.median(timings[1:]), 3),
          "p95_ms", round(np.percentile(timings[1:], 95), 3), "max_ms", round(max(timings[1:]), 3))
    np.save(output, outputs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    run(**vars(parser.parse_args()))
