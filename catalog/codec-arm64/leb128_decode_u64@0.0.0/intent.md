# codec-arm64/leb128_decode_u64@0.0.0

Decodes one unsigned 64-bit LEB128 / Protobuf varint from `src[0..len)` into writable 8-byte aligned `out_val`, returning bytes consumed (`1..10`) on success, `-11` (`-EAGAIN`) if truncated, or `-22` (`-EINVAL`) on 64-bit overflow.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
