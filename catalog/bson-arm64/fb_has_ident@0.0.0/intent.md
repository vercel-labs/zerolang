# bson-arm64/fb_has_ident@0.0.0

Validate FlatBuffers 4-byte ASCII file identifier at offset 4.

Checks whether `buf[0..len)` is at least 8 bytes and `buf[4..8]` consists of 4 printable non-space ASCII bytes (`0x21..0x7e`).
