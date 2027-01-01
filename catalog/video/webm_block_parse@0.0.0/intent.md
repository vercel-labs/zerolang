# video/webm_block_parse@0.0.0

Parse a Matroska/WebM `SimpleBlock` (`0xA3`) or `Block` (`0xA1`) payload from `src[0..len)` (`len` in `0..1048576`), including TrackNumber VINT (RFC 8794), big-endian signed 16-bit relative timestamp, flags byte, and all four Matroska lacing modes (`0` = none, `1` = Xiph, `2` = fixed-size, `3` = EBML signed-delta lacing).

## Interface
`webm_block_parse(src, len, hdr_out, frames_out, frames_cap) -> i64`
- `src` (`*const u8`, `len <= 1048576`): raw `SimpleBlock` or `Block` element data bytes.
- `hdr_out` (`*mut u8[32]`): 8 × little-endian `u32`:
  - `[0]` `track_number` (`u32`, `>= 1`)
  - `[4]` `rel_timestamp` (`i32`, sign-extended from BE `i16`)
  - `[8]` `flags` (`u32`, raw flags byte: bit 7 keyframe, bit 3 invisible, bits 2..1 lacing, bit 0 discardable)
  - `[12]` `lacing` (`u32`, `0..3`)
  - `[16]` `frame_count` (`u32`, `1..256`)
  - `[20]` `data_offset` (`u32`, byte offset of first frame payload in `src`)
  - `[24]` `total_payload_bytes` (`u32`, `len - data_offset`)
  - `[28]` `hdr_bytes` (`u32`, byte offset immediately after track VINT + rel_ts + flags)
- `frames_out` (`*mut u8`, `frames_cap <= 2048`): receives `frame_count` × 8-byte LE `{ offset_u32, size_u32 }` entries (`frames_cap >= frame_count * 8`).
- Returns `frame_count` (`1..256`) on success, or `-1` on malformed/truncated input, invalid VINT, zero track number, non-divisible fixed lacing, negative/overflowing EBML delta, or insufficient `frames_cap`.
