# mem-arm64/line_len@0.0.0

Scans a caller-owned byte buffer forward for the first LF (`0x0a`) byte and returns its offset, or `len` if no LF byte is present.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Pure read-only routine accepting arbitrary 1-byte alignment in any readable memory region.
