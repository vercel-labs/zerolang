# timer/earliest_deadline@0.0.0

## x86_64

Return the earlier of two unsigned 64-bit monotonic deadlines `min(a, b)`.

- ABI: `rdi = a`, `rsi = b` -> `rax = earliest`.

## arm64

- ABI: `x0 = a`, `x1 = b` -> `x0 = earliest`.

## wasm32

- ABI: `(a: i64, b: i64) -> earliest: i64`.
