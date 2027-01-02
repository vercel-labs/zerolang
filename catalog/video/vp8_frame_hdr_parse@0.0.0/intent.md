# video/vp8_frame_hdr_parse@0.0.0

Parses an RFC 6386 §9 VP8 compressed frame header (`4..65536` bytes): decodes the 3-byte uncompressed frame tag, validates the `0x9D 0x01 0x2A` keyframe start code and dimensions, decodes partition-0 boolean-coded header fields (color space, segmentation, loop-filter type/level/sharpness and deltas, token partition count, `y_ac_qi` + 5 signed quantizer deltas, and Golden/AltRef/Last refresh flags), validates token-partition table bounds, and writes a 64-byte little-endian descriptor.

## Signature
`(frame: ptr<u8>, frame_len: u64, out_hdr: ptr<u8>) -> i64`
- `frame` (`read`, `align: 1`, `frame_len` in `[4, 65536]`): raw VP8 frame bytes.
- `out_hdr` (`write`, `align: 4`, `64` bytes): receives 16 `i32` little-endian header fields (`frame_type`, `version`, `show_frame`, `first_part_offset`, `first_part_size`, `width`, `height`, `filter_type`, `loop_filter_level`, `sharpness_level`, `num_token_parts`, `y_ac_qi`, `y_dc_delta`, `y2_dc_delta`, `y2_ac_delta`, `packed_uv_deltas_and_refresh_flags`).
- Returns the byte offset of token partition 0 (`uncomp_len + first_part_size + (num_token_parts - 1) * 3`) on success, or `-1` on invalid or truncated input.
