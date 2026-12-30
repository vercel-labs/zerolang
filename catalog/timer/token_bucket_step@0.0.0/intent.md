# timer/token_bucket_step@0.0.0

## x86_64

Execute one pure token-bucket rate-limiter step: `avail = min(tokens + refill, capacity)`; returns `avail - cost` when `avail >= cost`, else `-1`.

- ABI: `rdi = tokens`, `rsi = capacity`, `rdx = refill`, `rcx = cost` (`0..2147483647`) -> `rax = rem` (`-1 | 0..2147483647`).

## arm64

- ABI: `x0 = tokens`, `x1 = capacity`, `x2 = refill`, `x3 = cost` -> `x0 = rem`.

## wasm32

- ABI: `(tokens: i32, capacity: i32, refill: i32, cost: i32) -> rem: i32`.
