# fpbits-arm64/f32_is_subnormal@0.0.0

Detect subnormal IEEE 754 binary32 bit patterns.

Returns `1` iff IEEE 754 binary32 `bits` is subnormal (`1 <= (bits & 0x7fffffff) <= 0x007fffff`), else `0`.
