# timer/is_expired@0.0.0

## x86_64

Return `1` if unsigned 64-bit monotonic timestamp `now >= deadline`, else `0`.

- ABI: `rdi = now` (`u64`), `rsi = deadline` (`u64`) -> `rax = expired` (`0 | 1`).
- Edge cases: `now < deadline`->`0`; `now == deadline`->`1`; `now > deadline` (incl. `u64::MAX`)->`1`.

## arm64

Return `1` if unsigned 64-bit monotonic timestamp `now >= deadline`, else `0`.

- ABI: `x0 = now` (`u64`), `x1 = deadline` (`u64`) -> `x0 = expired` (`0 | 1`).
- Edge cases: `now < deadline`->`0`; `now == deadline`->`1`; `now > deadline` (incl. `u64::MAX`)->`1`.

## wasm32

Return `1` if unsigned 64-bit monotonic `now >= deadline`, else `0`.

- ABI: `(now: i64, deadline: i64) -> expired: i32`.
