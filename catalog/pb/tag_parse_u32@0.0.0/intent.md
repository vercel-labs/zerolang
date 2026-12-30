# pb/tag_parse_u32@0.0.0

Decode and validate a 1..5-byte varint-encoded Protocol Buffers field tag at `[buf, buf + len)`: decodes the 32-bit unsigned varint (rejecting 5th byte `> 0x0f`) and verifies `wire_type <= 5`, `field_num >= 1`, and `field_num` outside the reserved `19000..19999` range. Returns the validated 32-bit tag zero-extended to `i64` (`8..0xfffffffd`), or `-1` on truncation, overflow, or invalid tag.

Pure leaf, 0 stack bytes.
