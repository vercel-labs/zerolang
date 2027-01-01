# video/av1_obu_hdr_parse@0.0.0

Parse an AV1 Open Bitstream Unit (OBU) header (AV1 §5.3.2) and optional LEB128 size field (AV1 §4.10.5) from `src[0..len)` (`len` in `0..1048576`) across `x86_64`, `arm64`, and `wasm32`.

- Validates `len >= 1`, `obu_forbidden_bit == 0` (bit 7 of `src[0]`), optional 1-byte extension header when `obu_extension_flag == 1`, and up to 8-byte LEB128 `obu_size` when `obu_has_size_field == 1` with `hdr_len + payload_size <= len`.
- When `obu_has_size_field == 0`, sets `payload_size = len - hdr_len` and `total_obu_size = len`.
- Writes 24 bytes (`6 × u32` LE) to `out[0..24)`: `[0] obu_type (0..15)`, `[4] flags (bit 0: has_size, bit 1: ext_flag, bits 8..10: temporal_id, bits 16..17: spatial_id)`, `[8] hdr_len`, `[12] payload_size`, `[16] total_obu_size`, `[20] reserved (0)`.
- Returns `0` on success, or `-1` on malformed, truncated, or out-of-bounds input without modifying `out`.
