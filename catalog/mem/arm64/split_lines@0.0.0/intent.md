# mem-arm64/split_lines@0.0.0

Splits a caller-owned byte buffer `buf[0..len-1]` on LF (`0x0a`) delimiters into packed 64-bit `(line_len << 32) | start_offset` entries (little-endian `{u32 start, u32 len}`) written to `out_spans`, returning the number of lines written.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Requires `out_spans` (span `len * 8`, 8-byte aligned) to be disjoint from `buf`.
