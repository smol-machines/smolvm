"""Exercise ONNX Runtime CUDA I/O binding and graph replay on changing inputs."""
import argparse
from collections import Counter
import hashlib
import json
import tempfile
import time

import numpy as np
import onnxruntime as ort


def check_conv(profile_dir):
    """Issue #2941 uses dynamic weights, so ORT cannot fold them at load time."""
    from onnx import TensorProto, helper

    rng = np.random.default_rng(0)
    w = rng.standard_normal((4, 3, 3, 3)).astype(np.float32)
    x = rng.standard_normal((1, 3, 8, 8)).astype(np.float32)
    inputs = {"x": x, "w": w}
    graph = helper.make_graph(
        [helper.make_node("Conv", ["x", "w"], ["y"], pads=[1] * 4)],
        "conv",
        [helper.make_tensor_value_info(k, TensorProto.FLOAT, v.shape) for k, v in inputs.items()],
        [helper.make_tensor_value_info("y", TensorProto.FLOAT, [1, 4, 8, 8])],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8)
    options = ort.SessionOptions()
    options.enable_profiling = True
    options.profile_file_prefix = f"{profile_dir}/conv"
    options.add_session_config_entry("session.disable_cpu_ep_fallback", "1")
    session = ort.InferenceSession(model.SerializeToString(), options,
                                   providers=["CUDAExecutionProvider"])
    session.disable_fallback()
    result, = session.run(None, inputs)
    with open(session.end_profiling()) as f:
        providers = [e["args"]["provider"] for e in json.load(f)
                     if e.get("args", {}).get("op_name") == "Conv" and "provider" in e["args"]]
    if providers != ["CUDAExecutionProvider"]:
        raise RuntimeError(f"expected one CUDA convolution, got {providers}")
    padded = np.pad(x, ((0, 0), (0, 0), (1, 1), (1, 1)))
    windows = np.lib.stride_tricks.sliding_window_view(padded, (3, 3), axis=(-2, -1))
    expected = np.einsum("nchwkl,ockl->nohw", windows, w)
    np.testing.assert_allclose(result, expected, rtol=1e-4, atol=1e-5, equal_nan=False)
    print("CUDA Conv", result.shape, hashlib.sha256(result.tobytes()).hexdigest())


def report(mode, timings):
    median, p95 = np.percentile(timings[4:], [50, 95])
    print(mode, "first_ms", round(timings[0], 3),
          "median_ms", round(median, 3), "p95_ms", round(p95, 3), flush=True)


def resident_batch(session, inputs, expected, requests, width):
    # Keep both inputs and a separate output for each request on the GPU.
    # Rotate the inputs so a stale output cannot pass the next batch.
    sources = [ort.OrtValue.ortvalue_from_numpy(x, "cuda", 0) for x in inputs]
    outputs = [ort.OrtValue.ortvalue_from_shape_and_type([1, 1000], np.float32, "cuda", 0)
               for _ in range(width)]
    bindings = []
    for source in sources:
        row = []
        for dest in outputs:
            io = session.io_binding()
            io.bind_ortvalue_input(session.get_inputs()[0].name, source)
            io.bind_ortvalue_output(session.get_outputs()[0].name, dest)
            row.append(io)
        bindings.append(row)
    options = ort.RunOptions()
    options.add_run_config_entry("disable_synchronize_execution_providers", "1")
    timings = []
    submitted = []
    for i in range(requests + 4):
        batch = [bindings[(i + j) % 2][j] for j in range(width)]
        start = time.perf_counter()
        for io in batch:
            session.run_with_iobinding(io, options)
        queued = time.perf_counter()
        for io in batch:
            io.synchronize_outputs()
        results = [io.copy_outputs_to_cpu()[0] for io in batch]
        timings.append((time.perf_counter() - start) * 1000)
        submitted.append((queued - start) * 1000)
        for j, result in enumerate(results):
            np.testing.assert_allclose(result, expected[(i + j) % 2],
                                       rtol=1e-4, atol=1e-5)
    report(f"resident_batch_{width}", timings)
    report(f"resident_submit_{width}", submitted)


def main(model, image, output, profile, requests, profile_dir, resident):
    from PIL import Image

    if requests < 1:
        raise ValueError("provide at least one measured request")
    with Image.open(image) as source:
        pixels = np.asarray(source.convert("RGB").resize((224, 224)), dtype=np.float32) / 255
    normalized = (pixels - np.float32([0.485, 0.456, 0.406])) / np.float32([0.229, 0.224, 0.225])
    x = normalized.transpose(2, 0, 1)[None].copy()
    inputs = [x, x[:, :, :, ::-1].copy()]
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.add_session_config_entry("session.disable_cpu_ep_fallback", "1")
    options.enable_profiling = profile
    options.profile_file_prefix = profile_dir + "/resnet"
    expected = []
    print("onnxruntime", ort.__version__, flush=True)
    for graph in (False, True):
        config = {"enable_cuda_graph": str(int(graph)), "cudnn_conv_algo_search": "HEURISTIC"}
        session = ort.InferenceSession(model, sess_options=options,
                                       providers=[("CUDAExecutionProvider", config)])
        session.disable_fallback()
        if session.get_providers()[0] != "CUDAExecutionProvider":
            raise RuntimeError("CUDA provider required")
        if not graph:
            name = session.get_inputs()[0].name
            timings = []
            for i in range(requests + 4):
                index = i % 2
                start = time.perf_counter()
                y, = session.run(None, {name: inputs[index]})
                timings.append((time.perf_counter() - start) * 1000)
                if i < 2:
                    expected.append(y.copy())
                else:
                    np.testing.assert_allclose(y, expected[index], rtol=1e-4, atol=1e-5)
            report("ordinary", timings)
        src = ort.OrtValue.ortvalue_from_numpy(x, "cuda", 0)
        dst = ort.OrtValue.ortvalue_from_shape_and_type([1, 1000], np.float32, "cuda", 0)
        io = session.io_binding()
        io.bind_ortvalue_input(session.get_inputs()[0].name, src)
        io.bind_ortvalue_output(session.get_outputs()[0].name, dst)
        timings = []
        phases = []
        for i in range(requests + 4):
            index = i % 2
            start = time.perf_counter()
            src.update_inplace(inputs[index])
            uploaded = time.perf_counter()
            session.run_with_iobinding(io)
            ran = time.perf_counter()
            y = io.copy_outputs_to_cpu()[0]
            finished = time.perf_counter()
            timings.append((finished - start) * 1000)
            phases.append((uploaded - start, ran - uploaded, finished - ran))
            np.testing.assert_allclose(y, expected[index], rtol=1e-4, atol=1e-5)
        report("graph" if graph else "bound", timings)
        print("median_us upload run readback", (np.median(phases[4:], axis=0) * 1e6).round(2))
        if resident and not graph:
            resident_batch(session, inputs, expected, requests, resident)
        if profile:
            with open(session.end_profiling()) as f:
                providers = Counter(event["args"]["provider"] for event in json.load(f)
                                    if "provider" in event.get("args", {}))
            print(providers)
            if set(providers) != {"CUDAExecutionProvider"}:
                raise RuntimeError("unexpected operator placement")
        del io, src, dst, session
    if np.array_equal(*expected) or not np.isfinite(expected).all():
        raise RuntimeError("unchanged or invalid predictions")
    print("top classes", np.argmax(expected, axis=-1).ravel())
    np.save(output, expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--conv", action="store_true", help="run the standalone cuDNN Conv check")
    parser.add_argument("model", nargs="?")
    parser.add_argument("image", nargs="?")
    parser.add_argument("output", nargs="?")
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--requests", type=int, default=50)
    parser.add_argument("--resident", type=int, choices=range(1, 33), default=0,
                        metavar="N", help="also time groups of 1–32 GPU-resident requests")
    args = parser.parse_args()
    conv = vars(args).pop("conv")
    with tempfile.TemporaryDirectory() as profile_dir:
        if conv:
            if args.model or args.profile or args.resident or args.requests != 50:
                parser.error("--conv takes no other arguments")
            check_conv(profile_dir)
        elif args.output is None:
            parser.error("supply model, image and output or use --conv")
        else:
            main(**vars(args), profile_dir=profile_dir)
