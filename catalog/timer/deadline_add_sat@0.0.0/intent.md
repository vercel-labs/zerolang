# timer/deadline_add_sat@0.0.0

## x86_64

Compute overflow-safe saturating monotonic deadline `sat_add(now, delta)` (`u64`).

- ABI: `rdi = now`, `rsi = delta` -> `rax = deadline`.

## arm64

- ABI: `x0 = now`, `x1 = delta` -> `x0 = deadline`.

## wasm32

- ABI: `(now: i64, delta: i64) -> deadline: i64`.
