# img/qoi_decode_rgba@0.0.0

Complete Quite OK Image (QOI v1.0) full-image decoder (`qoif` 14-byte header, 64-entry running pixel hash `(r*3 + g*5 + b*7 + a*11) & 63`, all 6 opcodes `QOI_OP_RUN`/`INDEX`/`DIFF`/`LUMA`/`RGB`/`RGBA`, and exact 8-byte `00 00 00 00 00 00 00 01` end marker) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(qoi_in, in_len, dst_rgba, dst_cap, scratch[256], info_out[16]) -> pixels_decoded | -1`
- `info_out[16]` (`4 × u32` LE): `[0] width`, `[4] height`, `[8] channels` (`3` or `4`), `[12] colorspace` (`0` or `1`).
- Fails closed (`-1`) on `in_len < 22` or `> 1 MiB`, bad `qoif` magic, zero/over-cap dimensions (`> 4096` or `w*h*4 > dst_cap`), invalid channels/colorspace, bad 8-byte end marker, truncated opcodes, run overflow, or trailing unconsumed bytes.
