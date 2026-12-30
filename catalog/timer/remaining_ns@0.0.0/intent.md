# timer/remaining_ns@0.0.0

## x86_64

Return saturating remaining nanoseconds until `deadline`: `deadline - now` when `deadline > now`, else `0` (zero underflow).

- ABI: `rdi = now` (`u64`), `rsi = deadline` (`u64`) -> `rax = rem` (`u64`).
- Edge cases: `now < deadline`->`deadline - now`; `now == deadline`->`0`; `now > deadline`->`0`.

## arm64

Return saturating remaining nanoseconds until `deadline`: `deadline - now` when `deadline > now`, else `0` (zero underflow).

- ABI: `x0 = now` (`u64`), `x1 = deadline` (`u64`) -> `x0 = rem` (`u64`).
- Edge cases: `now < deadline`->`deadline - now`; `now == deadline`->`0`; `now > deadline`->`0`.

## wasm32

Return saturating remaining nanoseconds (`deadline - now` when `deadline > now`, else `0`).

- ABI: `(now: i64, deadline: i64) -> rem: i64`.
