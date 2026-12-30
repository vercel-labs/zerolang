# pb/varint_len_u32@0.0.0

Return the byte length (`1..5`) of a complete 32-bit Protocol Buffers base-128 varint at `[buf, buf + len)` (requiring the 5th byte `<= 0x0f` to reject 32-bit overflow), or `0` if empty, truncated, or overlong.

Pure leaf, 0 stack bytes.
