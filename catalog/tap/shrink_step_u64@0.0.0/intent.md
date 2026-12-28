# tap/shrink_step_u64@0.0.0

Compute an overflow-free property-testing binary-search shrink candidate `lo + ((hi - lo) >> 1)` when `lo < hi`, else `lo`.

- ABI: `rdi = lo`, `rsi = hi` (`u64`) -> `rax = mid` (`u64`).
- Edge cases: `(0, 100)`->`50`; `(10, 11)`->`10`; `(50, 50)`->`50`; `(u64::MAX - 2, u64::MAX)`->`u64::MAX - 1` (no overflow).
