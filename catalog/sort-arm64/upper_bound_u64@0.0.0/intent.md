# sort-arm64/upper_bound_u64@0.0.0

Binary-searches sorted unsigned 64-bit array `arr[0..len)` (`len <= 1024`) for the first index `i` with `arr[i] > key`, or `len` if all elements are `<= key`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
