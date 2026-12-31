"""Start vLLM on loopback, check concurrent SSE chat and a midstream disconnect."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import threading
import time
from typing import NamedTuple


class Response(NamedTuple):
    text: str
    first: float
    start: float
    end: float
    request_id: str
    tokens: int


def connection(port):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=60)


def healthy(port):
    client = connection(port)
    try:
        client.request("GET", "/health")
        return client.getresponse().status == 200
    except OSError:
        return False
    finally:
        client.close()


def stream(port, prompt, length, barrier=None, cancel=False):
    client = connection(port)
    payload = {
        "model": "demo", "messages": [{"role": "user", "content": prompt}],
        "stream": True, "stream_options": {"include_usage": True},
        "temperature": 0, "max_tokens": 256 if cancel or length is None else length,
    }
    if length is not None:
        payload["ignore_eos"] = True
    payload = json.dumps(payload)
    try:
        if barrier:
            barrier.wait(timeout=10)
        start = time.perf_counter()
        client.request("POST", "/v1/chat/completions", payload, {"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError((response.status, response.read(1024)))
        text, first, tokens, finish, request_id = "", None, None, None, None
        for line in response:
            if not line.startswith(b"data: "):
                continue
            data = line[6:].strip()
            if data == b"[DONE]":
                break
            event = json.loads(data)
            if request_id is not None and event["id"] != request_id:
                raise RuntimeError("mixed stream IDs")
            request_id = event["id"]
            if event.get("usage"):
                tokens = event["usage"]["completion_tokens"]
            for choice in event["choices"]:
                finish = choice.get("finish_reason") or finish
                content = choice["delta"].get("content")
                if content:
                    if first is None:
                        first = time.perf_counter() - start
                        if cancel:
                            print("disconnect", request_id, flush=True)
                            return
                    text += content
        else:
            raise RuntimeError("stream ended without DONE")
        if length is None:
            valid = finish == "stop" and isinstance(tokens, int) and 0 < tokens <= 256
        else:
            valid = finish == "length" and tokens == length
        if not text or not valid or not request_id:
            raise RuntimeError((text, tokens, finish))
        return Response(text, first, start, time.perf_counter(), request_id, tokens)
    finally:
        client.close()


def sleep_cycle(port, handoff, cycle):
    def request(method, path):
        client = connection(port)
        try:
            client.request(method, path)
            response = client.getresponse()
            body = response.read()
            if response.status != 200:
                raise RuntimeError((path, response.status, body[:1024]))
            return body
        finally:
            client.close()

    for path, expected in (("/sleep?level=1", True), ("/wake_up", False)):
        start = time.perf_counter()
        request("POST", path)
        elapsed = time.perf_counter() - start
        if json.loads(request("GET", "/is_sleeping"))["is_sleeping"] is not expected:
            raise RuntimeError(f"unexpected state after {path}")
        print(path, "ms", round(elapsed * 1000, 2), flush=True)
        print("state", "idle" if expected else "awake", round(time.time()*1000), flush=True)
        time.sleep(2)
        if expected and handoff:
            # Keep the server asleep until the host reports a successful
            # second VM exit. Only exchange markers, never commands.
            (handoff / f"{cycle}.idle").touch(exist_ok=False)
            deadline = time.monotonic() + 120
            while not (handoff / f"{cycle}.done").is_dir():
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"GPU handoff {cycle} did not finish")
                time.sleep(0.1)


def check_chat_turns(port, prompts, pool):
    # Check ordinary chat independently of the fixed-length throughput probe.
    # Forcing more tokens can start a new turn after the model has finished.
    serial = [stream(port, prompt, None) for prompt in prompts]
    gate = threading.Barrier(len(prompts))
    concurrent = list(pool.map(lambda p: stream(port, p, None, gate), prompts))
    if len({r.request_id for r in concurrent}) != len(prompts) or not healthy(port):
        raise RuntimeError("repeated ID or unhealthy server after chat turns")
    for i, (one, many) in enumerate(zip(serial, concurrent)):
        if (one.text, one.tokens) != (many.text, many.tokens):
            raise RuntimeError(f"chat turn {i} changed under concurrency")
        digest = hashlib.sha256(one.text.encode()).hexdigest()
        print("turn", i, one.tokens, digest, flush=True)


def exercise(port, sleep, handoff, length):
    prompts = [f"Write a Python function that multiplies an integer by {i}." for i in range(2, 10)]
    serial = [stream(port, p, length) for p in prompts]
    print("first_serial_content_ms", round(serial[0].first * 1000, 2),
          "first_serial_total_ms", round((serial[0].end - serial[0].start) * 1000, 2), flush=True)
    baseline = [result.text for result in serial]
    if len(set(baseline)) != len(prompts):
        raise RuntimeError("indistinguishable responses")
    print("responses", json.dumps(baseline), flush=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        for i in range(3):
            if sleep:
                sleep_cycle(port, handoff, i)
            if i == 1:
                stream(port, prompts[0], length, cancel=True)
            gate = threading.Barrier(len(prompts))
            results = list(pool.map(lambda p: stream(port, p, length, gate), prompts))
            texts, first, starts, ends, ids, counts = zip(*results)
            elapsed = [end - start for start, end in zip(starts, ends)]
            wall = max(ends) - min(starts)
            if len(set(ids)) != len(ids) or not healthy(port):
                raise RuntimeError("repeated ID or unhealthy server")
            if list(texts) != baseline:
                raise RuntimeError(f"changed responses in round {i}: {texts!r}")
            print("round", i, "median_first_content_ms", round(statistics.median(first)*1000, 2),
                  "max_request_ms", round(max(elapsed)*1000, 2), flush=True)
            print("batch", i, "completion_tokens", sum(counts), "wall_ms", round(wall*1000, 3),
                  "tokens_per_s", round(sum(counts)/wall, 2), flush=True)
        check_chat_turns(port, prompts, pool)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("--tokens", type=int, choices=(32, 128), default=32)
    parser.add_argument("--kv-cache-gib", type=int, choices=(7, 10), default=7)
    parser.add_argument("--port", type=int, default=8038)
    parser.add_argument("--sleep", action="store_true",
                       help="Exercise level 1 sleep on isolated loopback only (enables vLLM development endpoints)")
    parser.add_argument("--handoff-dir", type=Path,
                        help="Wait for the host to run a separate GPU job during each sleep")
    args = parser.parse_args()
    if args.handoff_dir and (not args.sleep or not args.handoff_dir.is_dir()
                             or any(args.handoff_dir.iterdir())):
        parser.error("--handoff-dir requires --sleep and a fresh empty directory")
    if healthy(args.port):
        raise RuntimeError("a server is already running on the requested port")
    env = dict(os.environ, VLLM_NO_USAGE_STATS="1", HF_HUB_OFFLINE="1",
               TOKENIZERS_PARALLELISM="false", VLLM_HOST_IP="127.0.0.1",
               GLOO_SOCKET_IFNAME="lo", VLLM_ENABLE_V1_MULTIPROCESSING="1",
               VLLM_WORKER_MULTIPROC_METHOD="spawn")
    start = time.perf_counter()
    extra = []
    if args.sleep:
        env["VLLM_SERVER_DEV_MODE"] = "1"
        extra = ["--enable-sleep-mode"]
    extra.extend(["--attention-backend", "TRITON_ATTN"])
    server = subprocess.Popen([
        sys.executable, "-m", "vllm.entrypoints.openai.api_server", "--host", "127.0.0.1",
        "--port", str(args.port), "--model", args.model, "--served-model-name", "demo",
        "--dtype", "float16", "--max-model-len", "1024",
        "--max-num-seqs", "16", "--gpu-memory-utilization", "0.85", "--kv-cache-memory-bytes", str(args.kv_cache_gib << 30),
        "--enable-log-requests", "--max-log-len", "1", *extra,
    ], env=env, start_new_session=True)
    try:
        while not healthy(args.port):
            if server.poll() is not None or time.perf_counter() - start > 420:
                raise RuntimeError(f"server did not start, exit={server.poll()}")
            time.sleep(0.25)
        print("ready_s", round(time.perf_counter() - start, 2), flush=True)
        exercise(args.port, args.sleep, args.handoff_dir, args.tokens)
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                server.wait()
                raise


if __name__ == "__main__":
    main()
