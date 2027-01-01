# video/av1_frame_hdr_parse@0.0.0

Parse an AV1 §5.9 intra/keyframe `uncompressed_header()` from `src[0..len)` (`len` in `1..1048576`) given the 64-byte sequence-header output struct `seq_in[64]` produced by `video/av1_seq_hdr_parse@0.0.0`, across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(out[64], seq_in[64], src, len) -> tile_data_off | -1`.
- Composes directly with `video/av1_obu_hdr_parse@0.0.0` and `video/av1_seq_hdr_parse@0.0.0`: accepts full `OBU_FRAME` or `OBU_FRAME_HEADER` payloads and returns the byte-aligned offset (`tile_data_off`) where tile data begins.
- Parses both `reduced_still_picture_header == 1` (still-image / AVIF) and `reduced_still_picture_header == 0` intra keyframes (`KEY_FRAME` / `INTRA_ONLY`), `superres_params`, `render_size`, uniform `tile_info`, `quantization_params` (including signed 7-bit Y/U/V DC/AC deltas and `coded_lossless` detection), `delta_q_params` / `delta_lf_params`, `loop_filter_params`, `cdef_params`, `lr_params`, `read_tx_mode`, and `byte_alignment`.
- Writes 64 bytes (`16 × u32` LE) to `out[0..64)`:
  - `[0] frame_width`, `[4] frame_height`, `[8] frame_type (0|2)`
  - `[12] flags (show_frame | err_resil<<1 | dis_cdf<<2 | allow_st<<3 | allow_ibc<<4 | coded_lossless<<5 | tx_mode_select<<6 | dis_frame_end_cdf<<7 | superres_denom<<8 | delta_q_res<<12 | tile_sz_bytes<<16)`
  - `[16] base_q_idx`, `[20..36] delta_q_y_dc, delta_q_u_dc, delta_q_u_ac, delta_q_v_dc, delta_q_v_ac` (signed `i32` LE)
  - `[40] tile_cols`, `[44] tile_rows`
  - `[48] lf_packed (lf0 | lf1<<8 | lf_u<<16 | lf_v<<24)`
  - `[52] cdef_packed (damping | cdef_bits<<8 | y0_str<<16 | uv0_str<<24)`
  - `[56] lr_packed (lr0 | lr1<<8 | lr2<<16 | lf_sharp<<24)`
  - `[60] tile_data_off`.
- Fails closed (`-1`) on empty/oversized input, non-intra frames (`show_existing_frame == 1` or `INTER`/`SWITCH`), non-uniform tile spacing, active segmentation, active film-grain synthesis, or bitstream truncation.
