# buf/deque_u64_len@0.0.0

Validates a 24-byte `deque_hdr_v1` (`[head, len, cap]`) against `cap` (`1 <= cap <= 512`, `hdr.cap == cap`, `head < cap`, `len <= cap`) and returns `hdr.len` (`0..512`), or `-22` (`-EINVAL`) if invalid.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
