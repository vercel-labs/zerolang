# zstd-arm64/block_type_valid@0.0.0

Validate RFC 8878 Zstandard block header Block_Type field.

Returns `1` iff RFC 8878 §3.1.1.2 block header byte 0 has `Block_Type = (hdr >> 1) & 3` in `0..2` (Raw, RLE, Compressed; rejects reserved `3`), else `0`.
