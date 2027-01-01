# video/av1_seq_hdr_parse@0.0.0

Parse an AV1 §5.5.1 Sequence Header OBU payload (including full `timing_info`/`uvlc`/`decoder_model_info`/`initial_display_delay`/operating-points loop and §5.5.2 `color_config()` + `film_grain_params_present`) from `src[0..len)` (`len` in `0..4096`) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(out[64], src, len) -> 0 | -1`.
- Writes 64 bytes (`16 × u32` LE) to `out[0..64)`:
  - `[0] seq_profile (0..2)`, `[4] still_picture`, `[8] reduced_still_picture_header`
  - `[12] max_frame_width (1..65536)`, `[16] max_frame_height (1..65536)`, `[20] w_bits | (h_bits << 8)`
  - `[24] bit_depth (8|10|12)`, `[28] chroma_info (mono | sx<<1 | sy<<2 | crange<<3 | csp<<4 | sep_uv_dq<<6)`
  - `[32] color_primaries`, `[36] transfer_characteristics`, `[40] matrix_coefficients`
  - `[44] tool_flags` (bits 0..14: sb128, filter_intra, intra_edge, interintra, masked, warped, dual_filter, order_hint, jnt_comp, ref_mvs, superres, cdef, restoration, film_grain, frame_id_present; bits 16..17: `seq_force_screen_content_tools`; bits 18..19: `seq_force_integer_mv`; bits 20..23: `order_hint_bits`)
  - `[48] frame_id_info`, `[52] op0_info (seq_level_0 | seq_tier_0<<8 | op_cnt_m1<<16)`, `[56] bits_consumed`, `[60] reserved (0)`.
- Fails closed (`-1`) on `len == 0`, `len > 4096`, `seq_profile > 2`, `reduced_still_picture_header == 1 && still_picture == 0`, or bitstream truncation.
