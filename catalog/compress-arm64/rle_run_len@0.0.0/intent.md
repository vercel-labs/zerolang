# compress-arm64/rle_run_len@0.0.0

Computes the length of the leading run of identical bytes starting at `buf[0]` within `buf[0..len-1]` (returning `0` when `len == 0`).

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Pure read-only routine accepting arbitrary 1-byte alignment in any readable memory region.
