# timer/is_expired@0.0.0

Return `1` if unsigned 64-bit monotonic timestamp `now >= deadline`, else `0`.

- ABI: `rdi = now` (`u64`), `rsi = deadline` (`u64`) -> `rax = expired` (`0 | 1`).
- Edge cases: `now < deadline`->`0`; `now == deadline`->`1`; `now > deadline` (incl. `u64::MAX`)->`1`.
