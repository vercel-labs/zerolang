# video/av1_obu_parse@0.0.0

Parses one AV1 §5.3 Open Bitstream Unit (OBU) from `buf[pos..buf_len-1]`: validates `obu_forbidden_bit == 0` and legal `obu_type`, decodes optional OBU extension header (`temporal_id`, `spatial_id`), decodes §4.10.5 `leb128()` payload size (up to 8 bytes, fail-closed on overflow/truncation), and for `OBU_SEQUENCE_HEADER` (`obu_type == 1`) parses the §5.5.1 sequence profile, reduced-still flag, and `max_frame_width × max_frame_height`.

## Signature
`(buf: ptr<u8>, buf_len: u64, pos: u64, out_obu: ptr<u8>) -> i64`
- `buf` (`read`, `align: 1`, `buf_len` in `[1, 65536]`): AV1 OBU bitstream.
- `pos`: starting byte offset (`0 <= pos < buf_len`).
- `out_obu` (`write`, `align: 4`, `48` bytes = `12 × i32`): `{ obu_type, has_ext, has_size, temporal_id, spatial_id, payload_off, payload_size, next_pos, seq_profile, reduced_still_hdr, max_w, max_h }`.
- Returns `next_pos` on success, or `-1` on invalid or truncated OBU.
