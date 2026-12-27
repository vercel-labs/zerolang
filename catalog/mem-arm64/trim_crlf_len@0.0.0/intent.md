# mem-arm64/trim_crlf_len@0.0.0

Computes the length of a caller-owned byte buffer after removing all trailing CR (`0x0d`) and LF (`0x0a`) bytes.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Pure read-only routine accepting arbitrary 1-byte alignment in any readable memory region.
