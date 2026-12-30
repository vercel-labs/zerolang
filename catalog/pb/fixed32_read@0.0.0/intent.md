# pb/fixed32_read@0.0.0

Read a Protocol Buffers wire-type-5 (`fixed32` / `sfixed32` / `float`) 4-byte little-endian value from `[buf, buf + len)`: returns the unsigned 32-bit value zero-extended to `i64` (`0..4294967295`) if `len >= 4`, or `-1` if truncated.

Pure leaf, 0 stack bytes.
