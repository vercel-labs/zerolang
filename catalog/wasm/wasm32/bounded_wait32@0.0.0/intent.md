# wasm/bounded_wait32@0.0.0

## Behavior

Wait on a 32-bit atomic word at `addr` in imported shared linear memory (`env.memory`, 1 page) while its value equals `expected`, using a bounded `memory.atomic.wait32` timeout and a bounded retry loop.

1. If `addr > 65532` or `(addr & 3) != 0`, return `-1` (`0xffffffff`) without touching memory.
2. Clamp `timeout_ns` to at most `1000000000` ns (1 second) so every wait call has a finite non-negative timeout within the profile limit.
3. Load the word with `i32.atomic.load`. If it already differs from `expected`, return `1`.
4. If `max_retries == 0`, return `0` without waiting.
5. Repeat up to `max_retries` times: call `memory.atomic.wait32(addr, expected, i64.extend_i32_u(timeout_ns))`, discard the raw wait code, re-load the word with `i32.atomic.load`, and return `1` if it differs from `expected`.
6. If all `max_retries` waits finish and the word still equals `expected`, return `0`.

## Non-goals

- Does not run on the browser main thread where `[[CanBlock]]` is false. Declare the module worker-only (`--worker-only` for `verify-wasm-leaf` and `--blocking-context worker` for `prove`).
- Does not treat a wake return code (`0`) as proof that the condition changed. Spurious wakes and concurrent writers can leave the word equal to `expected`, so the loop always re-checks with `i32.atomic.load`.
- Does not perform an unbounded wait (`timeout = -1`).

## Limits and rulings

- Target is `wasm32-browser-threads` (`zerolang-wasm32-browser-threads-v1`) with imported shared `env.memory` (`min = 1`, `max = 1`, 65536 bytes).
- Return values are closed: `1` (condition met), `0` (retry budget exhausted), or `-1` (`0xffffffff`, unaligned or out-of-bounds address).
- The loop counts down `max_retries` to `0` by `1`, so termination holds for every unsigned 32-bit `max_retries` with no wraparound.
