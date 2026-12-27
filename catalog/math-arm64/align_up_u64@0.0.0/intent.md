# math-arm64/align_up_u64@0.0.0

Aligns unsigned 64-bit integer `x` up to a power-of-two boundary `align`, returning `0` if `align` is `0`, not a power of two, or `x + align - 1` overflows `u64`.

- Straight-line pure leaf, 0 stack bytes, 0 callee-saved registers modified.
