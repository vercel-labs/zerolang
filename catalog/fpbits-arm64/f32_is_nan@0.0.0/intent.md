# fpbits-arm64/f32_is_nan@0.0.0

Detect IEEE 754 binary32 NaN bit patterns.

Returns `1` iff IEEE 754 binary32 `bits` represents a quiet or signaling NaN (`(bits & 0x7fffffff) > 0x7f800000`), else `0`.
