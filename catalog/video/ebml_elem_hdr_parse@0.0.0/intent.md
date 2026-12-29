# ebml_elem_hdr_parse@0.0.0

Parse a Matroska/WebM EBML element header (1..4 byte Element ID VINT keeping the marker bit, followed by 1..8 byte Data Size VINT stripping the marker bit) from `src[0..len)` (`len` in `0..4096`). Rejects `len < 2`, invalid ID lead (`(src[0] & 0xf0) == 0`), invalid size lead (`0x00`), or truncated header (`id_len + size_len > len`). Recognizes RFC 8794 all-ones unknown-size sentinel and reports `data_size = 0xFFFFFFFFFFFFFFFF`. Writes `[elem_id_u64, data_size_u64, hdr_len_u64]` (24 bytes LE) to `out[0..24)` and returns `0`, or `-1` on error.
