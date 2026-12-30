# timer/cancel_flags_next@0.0.0

## x86_64

Propagate structured-concurrency cancellation flags from `parent` to `child`: `(child & 0x0f) | (parent & 0x0d)` (propagating cancel_req bit 0, deadline bit 2, closed bit 3 while preserving child ack bit 1).

- ABI: `rdi = parent` (`0..15`), `rsi = child` (`0..15`) -> `rax = merged` (`0..15`).

## arm64

- ABI: `x0 = parent`, `x1 = child` -> `x0 = merged`.

## wasm32

- ABI: `(parent: i32, child: i32) -> merged: i32`.
