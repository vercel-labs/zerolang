# fpbits-arm64/f32_is_finite@0.0.0

Detect finite IEEE 754 binary32 bit patterns.

Returns `1` iff IEEE 754 binary32 `bits` is finite (zero, subnormal, or normal: `(bits & 0x7fffffff) < 0x7f800000`), else `0`.
