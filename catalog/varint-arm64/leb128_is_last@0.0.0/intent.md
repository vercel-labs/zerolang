# varint-arm64/leb128_is_last@0.0.0

Detect final byte of an LEB128 varint sequence.

Returns `1` iff LEB128 continuation bit 7 is clear (`b <= 0x7f`), else `0`.
