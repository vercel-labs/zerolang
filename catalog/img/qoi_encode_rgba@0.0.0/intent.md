# img/qoi_encode_rgba@0.0.0

Complete Quite OK Image (QOI v1.0) full-image encoder (`qoif` 14-byte header, exact QOI spec opcode priority `RUN` → `INDEX` → `DIFF` → `LUMA` → `RGB` → `RGBA`, 64-entry running pixel hash `(r*3 + g*5 + b*7 + a*11) & 63`, and 8-byte `00 00 00 00 00 00 00 01` end marker) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(src_rgba, src_len, out_qoi, out_cap, scratch[256], cfg[16]) -> bytes_written | -1`
- `cfg[16]` (`4 × u32` LE): `[0] width (1..4096)`, `[4] height (1..4096)`, `[8] channels (3 or 4)`, `[12] colorspace (0 or 1)`.
- Fails closed (`-1`) on invalid dims/channels/colorspace, `src_len != width * height * 4`, `src_len > 16 MiB`, `out_cap > 16 MiB`, or output buffer overflow.
- Bit-exact with the reference QOI v1.0 encoder and lossless round-trip through `img/qoi_decode_rgba@0.0.0`.
