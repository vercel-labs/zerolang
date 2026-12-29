# img/row_dirty_mask64@0.0.0 proof card

- Code size: 84 bytes (21 instructions, 1 loop, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir` under `zerolang-neon-arm64-v1`, cross-checked with the independent `builtin-arm64` decoder.
- Oracle verification: `builtin-arm64` agrees on all 21 instructions.
- Bounds: the loop guard `subs xzr, x3, x4` with `x4 = nbytes & ~15` admits only offsets whose 16-byte block ends at or before `nbytes`, so a span of `nbytes` bytes is never read past its end. `nbytes = 0` skips the loop and returns mask 0.
- Termination: single back edge, counter `x3` advances by a constant 16, at most 256 iterations for the 4096-byte profile maximum.
- Public cases: 8, reported as skipped by `zero catalog verify` because no guest case adapter decides a `linux-aarch64` bundle on an `x86_64` host.
- Latency and throughput versus `clang -O3` and `rustc -O3`: measured outside this bundle by the `zl-android-damage` harness.
