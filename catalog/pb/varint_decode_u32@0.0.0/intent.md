# pb/varint_decode_u32@0.0.0

Decode a 1..5-byte 32-bit Protocol Buffers base-128 unsigned varint at `[buf, buf + len)` (requiring the 5th byte `<= 0x0f` to reject `>= 2^32`): returns the decoded unsigned 32-bit integer (`0..4294967295`) zero-extended to `i64`, or `-1` if empty, truncated, or overflowing 32 bits.

Pure leaf, 0 stack bytes.
