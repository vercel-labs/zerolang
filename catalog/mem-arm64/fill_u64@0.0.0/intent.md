# mem-arm64/fill_u64@0.0.0

Fills an 8-byte-aligned writable array of `count` unsigned 64-bit elements with `value` and returns `count`.

- Bounded loop (`max_iterations = count`), zero stack bytes, zero callee-saved registers modified.
- Writes only `dst[0 .. count*8 - 1]` in any writable memory region.
