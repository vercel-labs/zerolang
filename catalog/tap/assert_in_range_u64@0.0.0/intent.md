# tap/assert_in_range_u64@0.0.0

## x86_64

Return `1` if `lo <= val && val <= hi` (unsigned 64-bit inclusive range assertion), else `0`.

- ABI: `rdi = val`, `rsi = lo`, `rdx = hi` (`u64`) -> `rax = ok` (`0 | 1`).
- Edge cases: `val == lo`, `val == hi` -> `1`; `val < lo`, `val > hi`, inverted `lo > hi` -> `0`.

## arm64

Return `1` if `lo <= val && val <= hi` (unsigned 64-bit inclusive range assertion), else `0`.

- ABI: `x0 = val`, `x1 = lo`, `x2 = hi` (`u64`) -> `x0 = ok` (`0 | 1`).
- Edge cases: `val == lo`, `val == hi` -> `1`; `val < lo`, `val > hi`, inverted `lo > hi` -> `0`.
