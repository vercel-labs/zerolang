# bson-arm64/elem_type_valid@0.0.0

Validate BSON v1.1 element type tag byte.

Returns `1` iff `t` is a valid BSON v1.1 element type tag (`0x01..0x13`, `0x7f` MaxKey, or `0xff` MinKey), else `0`.
