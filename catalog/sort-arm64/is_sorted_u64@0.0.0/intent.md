# sort-arm64/is_sorted_u64@0.0.0

Returns `1` if the `len` unsigned 64-bit integers in `arr[0..len)` are non-decreasing (`arr[i-1] <= arr[i]`), or `0` otherwise (`1` for `len <= 1`).

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
