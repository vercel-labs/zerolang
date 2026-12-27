# buf-arm64/u64_fill@0.0.0

Fills `len` (`<= 1024`) unsigned 64-bit words in `arr[0..len)` with `val` and returns `len`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
