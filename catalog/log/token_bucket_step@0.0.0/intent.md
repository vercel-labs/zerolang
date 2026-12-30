# log/token_bucket_step@0.0.0

## x86_64

Pure stateless token-bucket rate limiter step: compute `avail = min(capacity, sat_add_u64(tokens, refill))`; if `capacity > INT64_MAX` or `avail < cost`, return `-1` (denied), else return `avail - cost` (allowed, remaining tokens `0..INT64_MAX`).

- ABI: `rdi = tokens`, `rsi = capacity`, `rdx = refill`, `rcx = cost` (`u64`) -> `rax = remaining` (`i64`, `-1..INT64_MAX`).

## arm64

Same stateless token-bucket rate limiter step.

- ABI: `x0 = tokens`, `x1 = capacity`, `x2 = refill`, `x3 = cost` (`u64`) -> `x0 = remaining` (`i64`, `-1..INT64_MAX`).

## wasm32

Same stateless token-bucket rate limiter step.

- ABI: `export "token_bucket_step" (tokens: i64, capacity: i64, refill: i64, cost: i64) -> i64`.
