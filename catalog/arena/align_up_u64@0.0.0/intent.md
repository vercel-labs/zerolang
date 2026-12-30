# arena/align_up_u64@0.0.0

Rounds unsigned 64-bit `val` up to the next multiple of power-of-two `align` (`(val + align - 1) & ~(align - 1)`), returning `0xffffffffffffffff` (`UINT64_MAX`) if `align == 0`, `align` is not a power of two, or `val + (align - 1)` overflows 64 bits.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
