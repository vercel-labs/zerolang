# buf-arm64/u64_total@0.0.0

Accumulates the wrapping 64-bit total (mod `2^64`) of `len` (`<= 1024`) unsigned 64-bit words in `arr[0..len)`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
