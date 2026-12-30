# pb/varint_encode_u32@0.0.0

Encode an unsigned 32-bit integer `val` (`0..4294967295`) as a Protocol Buffers base-128 varint into `out[0..out_len)` (`1..5` bytes): returns the exact byte count written (`1..5`) on success, or `-1` (leaving `out` untouched) if `out_len` is smaller than the required encoded size.

Pure memory-write leaf, 0 stack bytes.
