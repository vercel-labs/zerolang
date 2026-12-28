# bson-arm64/doc_len_le@0.0.0

Decode BSON document 32-bit little-endian byte length.

Decodes the signed 32-bit little-endian document length at `buf[0..4]` when `len >= 5` and `5 <= doc_len <= 0x7fffffff`, returning `0` on short buffers or invalid lengths.
