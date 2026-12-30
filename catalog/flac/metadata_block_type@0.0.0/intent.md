# flac/metadata_block_type@0.0.0

Decode the RFC 9639 §8.2 FLAC metadata block type from header byte 0 (`hdr_byte & 0x7f`):

- Returns `0` (STREAMINFO), `1` (PADDING), `2` (APPLICATION), `3` (SEEKTABLE), `4` (VORBIS_COMMENT), `5` (CUESHEET), or `6` (PICTURE).
- Returns `-1` for reserved (`7..126`) or forbidden (`127`) block types.
- Straight-line, zero stack bytes, zero memory accesses.
