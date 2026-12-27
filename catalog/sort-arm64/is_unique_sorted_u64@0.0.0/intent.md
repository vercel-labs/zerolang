# sort-arm64/is_unique_sorted_u64@0.0.0

Returns `1` if the `len` unsigned 64-bit integers in `arr[0..len)` are strictly increasing (`arr[i-1] < arr[i]`, sorted with no duplicates), or `0` otherwise (`1` for `len <= 1`).

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
