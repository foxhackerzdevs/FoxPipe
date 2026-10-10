#!/usr/bin/env python3
"""
FoxPipe loopback benchmark.

Runs a real receiver and a real sender as separate processes over
127.0.0.1 and measures wall-clock time for the whole transfer
(interpreter start, handshake, streaming, shutdown), then verifies the
received bytes are identical to what was sent. A run that corrupts data
is reported as FAILED rather than given a throughput number.

What this does and doesn't measure
----------------------------------
Loopback removes the network, so what you're measuring is the CPU cost
of FoxPipe itself: zlib, AES-256-GCM, and Python's per-chunk overhead.
That's an upper bound on what any real link could carry, not a
prediction of what you'll see across a LAN or the internet. Sender and
receiver also compete for the same CPU(s), so results depend heavily on
core count -- the environment line printed with the results records
this, and results are only comparable between runs on the same machine.

Usage
-----
    python3 benchmarks/bench.py                  # 64 MiB, 3 runs each
    python3 benchmarks/bench.py --size-mib 256 --runs 5
    python3 benchmarks/bench.py --foxpipe /path/to/foxpipe.py
"""
import argparse
import hashlib
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FOXPIPE = os.path.join(HERE, "..", "foxpipe.py")
PASSWORD = "bench-password"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_compressible(size):
    """Log-style lines with varying fields, so the ratio is realistic
    (a few x) rather than the absurd ratio of a repeated single line."""
    rng = random.Random(1234)
    paths = ["/api/v1/users", "/api/v1/orders", "/login", "/static/app.js", "/health"]
    out = bytearray()
    n = 0
    while len(out) < size:
        n += 1
        line = (
            f"2026-10-08T13:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z "
            f"INFO request id={rng.getrandbits(48):012x} "
            f"path={rng.choice(paths)} status={rng.choice([200, 200, 200, 404, 500])} "
            f"latency={rng.randint(1, 900)}ms user={rng.randint(1, 5000)}\n"
        )
        out += line.encode()
    return bytes(out[:size])


def make_incompressible(size):
    return os.urandom(size)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def one_transfer(foxpipe, data_path, expected_sha, compress, workdir):
    """Returns (seconds, ok, error_text)."""
    port = free_port()
    pw_file = os.path.join(workdir, "pw.txt")
    out_path = os.path.join(workdir, "received.bin")
    recv_err_path = os.path.join(workdir, "recv.err")

    with open(pw_file, "w") as f:
        f.write(PASSWORD + "\n")
    os.chmod(pw_file, 0o600)

    # The receiver accepts exactly one connection, so we can't probe the
    # port to see if it's up (the probe would BE the connection). Instead
    # wait for its "Listening" line, written to a file so the per-chunk
    # progress output can never fill a pipe and stall it.
    with open(out_path, "wb") as out_f, open(recv_err_path, "wb") as err_f:
        recv = subprocess.Popen(
            [sys.executable, foxpipe, "receive", str(port), "--password-file", pw_file],
            stdout=out_f, stderr=err_f,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            with open(recv_err_path, "rb") as f:
                if b"Listening on" in f.read():
                    break
            if recv.poll() is not None:
                return 0.0, False, "receiver exited before listening"
            time.sleep(0.02)
        else:
            recv.kill()
            return 0.0, False, "receiver never reported listening"

        cmd = [sys.executable, foxpipe, "send", "127.0.0.1", str(port),
               "--password-file", pw_file, "--file", data_path]
        if not compress:
            cmd.append("--no-compress")

        t0 = time.perf_counter()
        send = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            send_rc = send.wait(timeout=600)
            recv_rc = recv.wait(timeout=60)
        except subprocess.TimeoutExpired:
            send.kill()
            recv.kill()
            return 0.0, False, "timed out"
        elapsed = time.perf_counter() - t0

    if send_rc != 0 or recv_rc != 0:
        return elapsed, False, f"nonzero exit (sender={send_rc}, receiver={recv_rc})"
    if sha256_file(out_path) != expected_sha:
        return elapsed, False, "received bytes differ from sent bytes"
    return elapsed, True, ""


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def main():
    ap = argparse.ArgumentParser(description="FoxPipe loopback benchmark")
    ap.add_argument("--size-mib", type=int, default=64)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--foxpipe", default=DEFAULT_FOXPIPE)
    args = ap.parse_args()

    foxpipe = os.path.abspath(args.foxpipe)
    if not os.path.exists(foxpipe):
        sys.exit(f"foxpipe.py not found at {foxpipe} (use --foxpipe)")

    version = subprocess.run(
        [sys.executable, foxpipe, "--version"], capture_output=True, text=True
    ).stdout.strip() or "unknown"

    size = args.size_mib * 1024 * 1024
    print(f"Generating {args.size_mib} MiB test payloads...", file=sys.stderr)
    datasets = [
        ("log-like text", make_compressible(size)),
        ("random bytes", make_incompressible(size)),
    ]

    with tempfile.TemporaryDirectory() as workdir:
        # Fixed per-transfer cost (interpreter start + SPAKE2 handshake +
        # shutdown), measured with a 1-byte payload, so it can be told
        # apart from steady-state streaming cost.
        tiny_path = os.path.join(workdir, "tiny.bin")
        with open(tiny_path, "wb") as f:
            f.write(b"x")
        tiny_sha = hashlib.sha256(b"x").hexdigest()

        # One discarded warm-up transfer first. The very first run pays
        # for cold bytecode/import caches and would inflate the baseline
        # (and make the "fixed overhead" larger than a whole small
        # transfer, which can't be right for a floor).
        secs, ok, err = one_transfer(foxpipe, tiny_path, tiny_sha, True, workdir)
        if not ok:
            sys.exit(f"warm-up transfer failed: {err}")

        overheads = []
        for _ in range(args.runs):
            secs, ok, err = one_transfer(foxpipe, tiny_path, tiny_sha, True, workdir)
            if not ok:
                sys.exit(f"baseline transfer failed: {err}")
            overheads.append(secs)
        overhead = statistics.median(overheads)

        rows = []
        failures = []
        for name, data in datasets:
            path = os.path.join(workdir, "payload.bin")
            with open(path, "wb") as f:
                f.write(data)
            sha = hashlib.sha256(data).hexdigest()
            zratio = len(data) / len(zlib.compress(data))

            for compress in (True, False):
                label = "zlib on" if compress else "--no-compress"
                times = []
                bad = None
                for i in range(args.runs):
                    print(f"  {name} / {label} / run {i + 1}/{args.runs}",
                          file=sys.stderr)
                    secs, ok, err = one_transfer(foxpipe, path, sha, compress, workdir)
                    if not ok:
                        bad = err
                        break
                    times.append(secs)
                if bad:
                    failures.append((name, label, bad))
                    rows.append((name, label, zratio, None, None))
                else:
                    med = statistics.median(times)
                    rows.append((name, label, zratio, med, args.size_mib / med))

    print()
    print(f"FoxPipe {version.replace('FoxPipe ', '')} loopback benchmark, "
          f"{args.size_mib} MiB payload, median of {args.runs} run(s)\n")
    print("| Payload | Mode | zlib ratio | Time (s) | Throughput (MiB/s) |")
    print("|---|---|---|---|---|")
    for name, label, zratio, med, tput in rows:
        if med is None:
            print(f"| {name} | {label} | {zratio:.1f}x | FAILED | FAILED |")
        else:
            print(f"| {name} | {label} | {zratio:.1f}x | {med:.2f} | {tput:.1f} |")
    print()
    print(f"Fixed per-transfer overhead (1-byte payload: interpreter start, "
          f"SPAKE2 handshake, shutdown): {overhead:.2f}s")
    print()
    print("Environment: "
          f"{cpu_model()}, {os.cpu_count()} logical CPU(s), "
          f"{platform.system()} {platform.release()}, Python {platform.python_version()}")
    print("Throughput is end-to-end wall clock, so it includes the fixed "
          "overhead above. Loopback measures FoxPipe's own CPU cost, not a "
          "real network.")

    if failures:
        print()
        for name, label, err in failures:
            print(f"FAILED: {name} / {label}: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
