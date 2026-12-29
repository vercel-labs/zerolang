# fpbits-arm64/f64_is_nan@0.0.0

Detect IEEE 754 binary64 NaN bit patterns.

Returns `1` iff IEEE 754 binary64 `bits` represents a quiet or signaling NaN (11-bit exponent `0x7ff` and nonzero 52-bit fraction), else `0`.
