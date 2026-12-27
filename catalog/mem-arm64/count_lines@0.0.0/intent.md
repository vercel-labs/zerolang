# mem-arm64/count_lines@0.0.0

Counts text lines in a caller-owned byte buffer `buf[0..len-1]`: returns `0` when `len == 0`, otherwise counts LF (`0x0a`) delimiters plus `1` if the final byte is not LF.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Pure read-only routine accepting arbitrary 1-byte alignment in any readable memory region.
