# img/webp_riff_vp8_write@0.0.0

RIFF `WEBP` container + `VP8 ` chunk writer (with RIFF even-byte padding) and RFC 6386 §9.1 VP8 uncompressed 10-byte keyframe header writer (`frame_type = 0`, `version`, `show_frame`, `first_part_size`, `0x9D 0x01 0x2A` start code, 14-bit `width`/`height`, 2-bit `h_scale`/`v_scale`) across `x86_64`, `arm64`, and `wasm32`. Exact encoder dual of `img/webp_riff_vp8_parse@0.0.0`.

- Signature: `(cfg[32], payload_in, payload_len, dst, dst_cap) -> total_bytes | -1`
- `cfg[32]` (`8 × u32` LE): `[0] width (1..16383)`, `[4] height (1..16383)`, `[8] first_part_size (1..524287, <= payload_len)`, `[12] version (0..3)`, `[16] show_frame (0..1)`, `[20] h_scale (0..3)`, `[24] v_scale (0..3)`, `[28] flags (0 = RIFF WEBP + VP8 chunk + 10B keyframe header + payload + even pad, 1 = raw VP8 10B keyframe header + payload)`.
- `payload_len <= 16777184` (`16 MiB - 32`), `dst_cap <= 16777216` (`16 MiB`).
- Fails closed (`-1`, leaving `dst` untouched) on invalid parameters, out-of-range fields, `first_part_size > payload_len`, or insufficient `dst_cap`.
