# pb/bool_varint_valid@0.0.0

Parse a canonical single-byte Protocol Buffers `bool` varint at `[buf, buf + len)`: returns `0` if `len >= 1 && buf[0] == 0x00`, `1` if `len >= 1 && buf[0] == 0x01`, or `-1` if empty or non-canonical (`buf[0] >= 2`).

Pure leaf, 0 stack bytes.
