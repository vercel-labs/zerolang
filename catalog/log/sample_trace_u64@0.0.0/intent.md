# log/sample_trace_u64@0.0.0

## x86_64

Deterministic trace/log head-sampling decision: mix 64-bit `trace_id` with the SplitMix64 finalizer avalanche (`x ^= x >> 30; x *= 0xbf58476d1ce4e5b9; x ^= x >> 27; x *= 0x94d049bb133111eb; x ^= x >> 31`) and return `1` if `mixed < threshold` (unsigned), with exact edge semantics `threshold == 0 -> 0` and `threshold == UINT64_MAX -> 1`.

- ABI: `rdi = trace_id` (`u64`), `rsi = threshold` (`u64`) -> `rax = sampled` (`0 | 1`).

## arm64

Same deterministic SplitMix64 trace head-sampling decision.

- ABI: `x0 = trace_id` (`u64`), `x1 = threshold` (`u64`) -> `x0 = sampled` (`0 | 1`).

## wasm32

Same deterministic SplitMix64 trace head-sampling decision.

- ABI: `export "sample_trace_u64" (trace_id: i64, threshold: i64) -> i64` (`0 | 1`).
