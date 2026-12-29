# path_bool_combine@0.0.0

Combine `n` (`0..4096`) 8-bit path coverage samples `a[0..n)` and `b[0..n)` into disjoint `out[0..n)` under path boolean op `op` (`0 = union: max(a, b)`, `1 = intersect: min(a, b)`, `2 = difference: max(0, a - b)`, `3 = xor: |a - b|`). Returns `0`.
