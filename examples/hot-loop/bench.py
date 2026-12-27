#!/usr/bin/env python3
"""Paired randomized benchmark harness for host vs host + zerolang."""
import argparse
import json
import math
import random
import statistics
import subprocess
import sys
import zlib
from pathlib import Path

T_CRIT_95 = {
    4: 2.776445, 5: 2.570582, 6: 2.446912, 7: 2.364624, 8: 2.306004,
    9: 2.262157, 10: 2.228139, 14: 2.144787, 19: 2.093024, 24: 2.063899,
    29: 2.045230, 39: 2.022691, 49: 2.009575,
}

def t_crit(df: int) -> float:
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    if df < 4:
        return 3.182446
    return 1.959964

def expected_zlib_adler32(size: int) -> int:
    state = 0x9e3779b97f4a7c15
    mask = (1 << 64) - 1
    buf = bytearray(size)
    for i in range(size):
        state = (state * 6364136223846793005 + 1442695040888963407) & mask
        buf[i] = (state >> 56) & 0xff
    return zlib.adler32(buf) & 0xffffffff

def run_once(binary: str, mode: str, leaf: str, size: int, iters: int):
    res = subprocess.run(
        [binary, "bench", mode, leaf, str(size), str(iters)],
        capture_output=True, text=True, check=True,
    )
    parts = res.stdout.strip().split()
    if len(parts) != 4 or parts[0] != mode:
        raise RuntimeError(f"unexpected output from {binary}: {res.stdout!r}")
    return int(parts[1]), int(parts[2]), int(parts[3])

def format_speed(factor: float) -> str:
    if factor >= 1.0:
        return f"{factor:.2f}× faster"
    return f"{(1.0 / factor):.2f}× slower"

def summarize_pairs(a_ns, b_ns, total_bytes: int):
    n = len(a_ns)
    factors = [a / b for a, b in zip(a_ns, b_ns)]
    logs = [math.log(x) for x in factors]
    mean_log = statistics.mean(logs)
    sd_log = statistics.stdev(logs) if n > 1 else 0.0
    half = t_crit(n - 1) * sd_log / math.sqrt(n)
    geomean = math.exp(mean_log)
    ci_lo = math.exp(mean_log - half)
    ci_hi = math.exp(mean_log + half)
    a_med_ms = statistics.median(a_ns) / 1e6
    b_med_ms = statistics.median(b_ns) / 1e6
    gib = total_bytes / (1024 ** 3)
    return {
        "pairs": n,
        "geomean": geomean,
        "ci95_lo": ci_lo,
        "ci95_hi": ci_hi,
        "host_median_ms": a_med_ms,
        "zero_median_ms": b_med_ms,
        "host_gib_s": gib / (a_med_ms / 1e3),
        "zero_gib_s": gib / (b_med_ms / 1e3),
    }

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--leaf", required=True)
    ap.add_argument("--size", type=int, default=4 * 1024 * 1024)
    ap.add_argument("--iters", type=int, default=64)
    ap.add_argument("--aa-pairs", type=int, default=10)
    ap.add_argument("--pairs", type=int, default=30)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    # 1. Multi-size output diff inside the host binary
    diff_res = subprocess.run(
        [args.bin, "diff", args.leaf],
        capture_output=True, text=True, check=True,
    )
    expected = expected_zlib_adler32(args.size)
    rng = random.Random(args.seed)

    # 2. A/A control (host vs host, randomized order within each pair)
    aa_a, aa_b = [], []
    for _ in range(args.aa_pairs):
        first_a = rng.choice([True, False])
        c1, t1, _ = run_once(args.bin, "host", args.leaf, args.size, args.iters)
        c2, t2, _ = run_once(args.bin, "host", args.leaf, args.size, args.iters)
        if c1 != expected or c2 != expected:
            raise RuntimeError(f"checksum mismatch in A/A: {c1:#x}, {c2:#x}, expected {expected:#x}")
        if first_a:
            aa_a.append(t1)
            aa_b.append(t2)
        else:
            aa_b.append(t1)
            aa_a.append(t2)
    aa = summarize_pairs(aa_a, aa_b, args.size * args.iters)

    # 3. Randomized interleaved A/B pairs (host vs host + zerolang)
    ab_host, ab_zero = [], []
    for _ in range(args.pairs):
        host_first = rng.choice([True, False])
        if host_first:
            ch, th, _ = run_once(args.bin, "host", args.leaf, args.size, args.iters)
            cz, tz, _ = run_once(args.bin, "zero", args.leaf, args.size, args.iters)
        else:
            cz, tz, _ = run_once(args.bin, "zero", args.leaf, args.size, args.iters)
            ch, th, _ = run_once(args.bin, "host", args.leaf, args.size, args.iters)
        if ch != expected or cz != expected:
            raise RuntimeError(f"checksum mismatch in A/B: host={ch:#x} zero={cz:#x} expected={expected:#x}")
        ab_host.append(th)
        ab_zero.append(tz)
    ab = summarize_pairs(ab_host, ab_zero, args.size * args.iters)

    print(f"[{args.host}] diff: {diff_res.stdout.strip()} cases match, 4 MiB checksum {expected:#010x} matches zlib.adler32")
    print(f"[{args.host}] A/A control (n={aa['pairs']}): {aa['geomean']:.2f}× (95% CI {aa['ci95_lo']:.2f}×..{aa['ci95_hi']:.2f}×)")
    print(
        f"[{args.host}] {args.host}-only median {ab['host_median_ms']:.2f} ms ({ab['host_gib_s']:.2f} GiB/s), "
        f"{args.host} + zerolang median {ab['zero_median_ms']:.2f} ms ({ab['zero_gib_s']:.2f} GiB/s)"
    )
    print(
        f"[{args.host}] result (n={ab['pairs']}): {format_speed(ab['geomean'])} "
        f"(95% CI {ab['ci95_lo']:.2f}×..{ab['ci95_hi']:.2f}×)"
    )

    if args.json_out:
        payload = {
            "host": args.host,
            "checksum_hex": f"{expected:#010x}",
            "size_bytes": args.size,
            "iters": args.iters,
            "aa_control": {"host_a_ns": aa_a, "host_b_ns": aa_b, "summary": aa},
            "ab_benchmark": {"host_ns": ab_host, "zero_ns": ab_zero, "summary": ab},
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n")
    return 0

if __name__ == "__main__":
    sys.exit(main())
