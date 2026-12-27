# arena-arm64/init@0.0.0

Initializes an `arena_v1` header (`[0]=base`, `[8]=base`, `[16]=base+capacity`) returning `0`, or zeroes all fields and returns `-22` (`-EINVAL`) on null/error-sentinel/wrapping base (AArch64 parity with `arena/init`).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
