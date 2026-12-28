# bson-arm64/elem_is_numeric@0.0.0

Detect BSON v1.1 numeric element type tag.

Returns `1` iff BSON element type `t` is numeric (`0x01`=double, `0x10`=int32, `0x12`=int64, `0x13`=decimal128), else `0`.
