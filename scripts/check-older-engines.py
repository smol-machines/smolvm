#!/usr/bin/env python3
"""Check that older releases continue a machine this build saves.

    check-older-engines.py path/to/smolvm [VERSION...]

Saves a running machine with the given build and continues it on the oldest
release the build says can, and on each published VERSION. Fails unless each has
its memory, its disk, its still-running process and its network. A cloud goes by
what the build says when it picks a server, so if the oldest one fails, either
fix the build or raise OLDEST_ENGINE in crates/smolvm-pack/src/oldest_engine.rs.

Needs a Mac or an x86-64 Linux host with KVM on Intel.
"""

import concurrent.futures
import glob
import json
import os
import platform
import subprocess
import sys
import tempfile

IMAGE = "public.ecr.aws/docker/library/alpine:3.20"
FILL = (
    "mkdir -p /dev/shm; echo in-memory > /dev/shm/kept; echo on-disk > /root/kept; "
    "(i=0; while :; do i=$((i+1)); echo $i > /dev/shm/count; sleep 0.2; done) >/dev/null 2>&1 & "
    "sleep 1; sync"
)
LOOK = (
    "cat /dev/shm/kept /root/kept; a=$(cat /dev/shm/count); sleep 1; b=$(cat /dev/shm/count); "
    '[ "$b" -gt "$a" ] && echo still-running; echo new > /root/new && sync && echo writable; '
    "wget -q -T 10 -O /dev/null http://example.com && echo network"
)
WANT = ["in-memory", "on-disk", "still-running", "writable", "network"]


class Failed(Exception):
    pass


class Engine:
    """One build, with a home of its own so builds share no state."""

    def __init__(self, binary, home):
        os.makedirs(home)
        self.binary = binary
        self.env = dict(os.environ, HOME=home)
        for name in [n for n in self.env if n.startswith(("SMOLVM_", "XDG_"))]:
            del self.env[name]

    def __call__(self, *args):
        try:
            done = subprocess.run(
                [self.binary, "machine", *args],
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            raise Failed(f"machine {args[0]} did not finish in 180 s")
        if done.returncode:
            raise Failed(f"machine {args[0]}: {done.stdout.strip()[-600:]}")
        return done.stdout


def published(version, into):
    system = {"Darwin": "darwin", "Linux": "linux"}[platform.system()]
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64"}[platform.machine()]
    pattern = f"smolvm-{version}-{system}-{arch}.tar.gz"
    directory = os.path.join(into, version)
    os.makedirs(directory)
    url = f"https://github.com/smol-machines/smolvm/releases/download/v{version}/{pattern}"
    subprocess.run(
        ["curl", "-fsSL", "--retry", "5", "-o", os.path.join(directory, pattern), url],
        check=True,
    )
    subprocess.run(["tar", "xzf", os.path.join(directory, pattern), "-C", directory], check=True)
    return glob.glob(os.path.join(directory, "*", "smolvm"))[0]


def continues(engine, saved):
    try:
        engine("create", "--name", "continued", "--from", saved)
        engine("start", "--name", "continued")
        seen = engine("exec", "--name", "continued", "--", "sh", "-c", LOOK).split()
        missing = [want for want in WANT if want not in seen]
        return f"continued without: {', '.join(missing)}" if missing else None
    except Failed as failed:
        return str(failed)
    finally:
        try:
            engine("delete", "--name", "continued", "-f")
        except Failed:
            pass


def main(binary, versions):
    with tempfile.TemporaryDirectory(prefix="smolold", dir="/tmp") as root:
        new = Engine(os.path.abspath(binary), os.path.join(root, "new"))
        saved = os.path.join(root, "saved.smolcheckpoint")
        try:
            new("create", "--name", "saved", "--net", "--image", IMAGE, "--mem", "512", "--cpus", "1")
            new("start", "--name", "saved")
            new("exec", "--name", "saved", "--", "sh", "-c", FILL)
            oldest = json.loads(new("checkpoint-requirements", "--name", "saved"))["oldest_engine"]
            new("checkpoint", "--name", "saved", "--output", saved)
        finally:
            new("delete", "--name", "saved", "-f")
        print(f"this build says {oldest} or newer continues what it saves", flush=True)

        def check(version):
            engine = Engine(published(version, root), os.path.join(root, f"home-{version}"))
            return continues(engine, saved)

        failed = False
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            tried = {
                version: pool.submit(check, version)
                for version in dict.fromkeys([oldest, *versions])
            }
            for version, job in tried.items():
                problem = job.result()
                print(f"{version}: {problem or 'continues it'}", flush=True)
                failed |= problem is not None
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
