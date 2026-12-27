# arena-arm64/pool64_used@0.0.0

Returns the allocated slot count (`0..64`) of a `pool_hdr_v1` header, or `0` if header invariants (`1 <= cap <= 64`, `used <= cap`) are violated.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
