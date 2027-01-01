# img/webp_riff_vp8_parse@0.0.0

RIFF `WEBP` container scanner (`VP8X`, `ALPH`, `VP8 ` chunks with RIFF even-byte padding) and RFC 6386 §9.1 VP8 uncompressed 10-byte keyframe header parser (`frame_type == 0`, `version`, `show_frame`, `first_part_size`, `0x9D 0x01 0x2A` start code, 14-bit `width`/`height`, 2-bit `h_scale`/`v_scale`) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(in_buf, in_len, info_out[64], flags) -> vp8_data_len | -1`
- `flags = 0`: parse RIFF `WEBP` container (supports simple `VP8 ` and extended `VP8X` + optional `ALPH` + `VP8 `).
- `flags = 1`: parse raw VP8 keyframe payload directly (reusable for Phase 4a `.ivf`/`.webm` VP8 frames).
- Fails closed (`-1`) on invalid RIFF/WEBP magic, truncated chunk/RIFF length, missing `VP8 ` chunk, non-keyframe (`frame_type != 0`), invalid `version > 3`, missing `0x9D 0x01 0x2A` sync code, zero dimensions, or `10 + first_part_size > vp8_data_len`.
