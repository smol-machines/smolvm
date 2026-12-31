"""Train a CIFAR-10 convolutional network with Adam and save test logits."""

import argparse
import tarfile
import time

import jax
import jax.numpy as jnp
import numpy as np


def model(params, x):
    x = x.astype(jnp.float32) / 127.5 - 1
    for w, b in params[:-1]:
        x = jax.lax.conv_general_dilated(
            x, w, (2, 2), "SAME", dimension_numbers=("NHWC", "HWIO", "NHWC")
        )
        x = jax.nn.relu(x + b)
    w, b = params[-1]
    return x.reshape(len(x), -1) @ w + b


def loss(params, x, y):
    log_probs = jax.nn.log_softmax(model(params, x))
    return -(log_probs * jax.nn.one_hot(y, 10)).sum(-1).mean()


@jax.jit
def epoch(state, x, y):
    def body(i, state):
        p, m, v, t = state
        g = jax.grad(loss)(p, x[i], y[i])
        m = jax.tree.map(lambda a, b: 0.9 * a + 0.1 * b, m, g)
        v = jax.tree.map(lambda a, b: 0.999 * a + 0.001 * b**2, v, g)
        t = t + 1
        p = jax.tree.map(
            lambda w, a, b: w - 0.001 * (a / (1 - 0.9**t))
            / (jnp.sqrt(b / (1 - 0.999**t)) + 1e-8),
            p, m, v,
        )
        return p, m, v, t

    return jax.lax.fori_loop(0, len(x), body, state)


def dataset(path):
    names = [f"data_batch_{i}" for i in range(1, 6)] + ["test_batch"]
    with tarfile.open(path, "r|gz") as archive:
        batches = {}
        for member in archive:
            for name in names:
                if member.name == f"cifar-10-batches-bin/{name}.bin":
                    if not member.isfile() or member.size != 30730000:
                        raise ValueError("invalid CIFAR-10 batch")
                    batches[name] = np.frombuffer(archive.extractfile(member).read(), np.uint8)
    rows = np.concatenate([batches[n] for n in names]).reshape(-1, 3073)
    return rows[:, 1:].reshape(-1, 3, 32, 32).transpose(0, 2, 3, 1), rows[:, 0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("output")
    args = parser.parse_args()
    print(jax.__version__, jax.devices())
    if jax.default_backend() != "gpu":
        raise RuntimeError("CUDA device required")
    x, y = dataset(args.archive)
    rng = np.random.default_rng(117)

    def layer(*shape):
        scale = (2 / np.prod(shape[:-1])) ** 0.5
        w = rng.normal(0, scale, shape).astype(np.float32)
        return jnp.asarray(w), jnp.zeros(shape[-1])

    params = (layer(3, 3, 3, 32), layer(3, 3, 32, 64), layer(3, 3, 64, 128), layer(2048, 10))
    zeros = jax.tree.map(jnp.zeros_like, params)
    state = params, zeros, zeros, 0
    images = jnp.asarray(x[:50000]).reshape(-1, 250, 32, 32, 3)
    labels = jnp.asarray(y[:50000]).reshape(-1, 250)
    jax.block_until_ready((state, images, labels))
    for i in range(5):
        start = time.perf_counter()
        state = jax.block_until_ready(epoch(state, images, labels))
        print("epoch", i, "ms", round((time.perf_counter() - start) * 1000, 3))

    predict = jax.jit(model)
    scores = np.concatenate([np.asarray(predict(state[0], batch)) for batch in np.split(x[50000:], 40)])
    accuracy = (scores.argmax(1) == y[50000:]).mean()
    print("accuracy", accuracy)
    if not np.isfinite(scores).all() or accuracy < 0.55:
        raise RuntimeError("classifier did not converge")
    np.save(args.output, scores)


if __name__ == "__main__":
    main()
