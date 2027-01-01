# jpeg/huffman_mcu_encode@0.0.0

Encodes one baseline JPEG 8×8 quantized DCT block (`64 × i16` LE in natural row-major 8×8 order) into ITU-T T.81 entropy-coded bytes with automatic `0xFF00` byte stuffing, DC DPCM prediction, AC RLE/ZRL/EOB, and optional byte-boundary `1`-bit flush across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(block_in[128], dc_enc[64], ac_enc[1024], state_io[24], out_buf, out_cap) -> bytes_written | -1`
- `dc_enc[64]` (`16 × u32` LE) and `ac_enc[1024]` (`256 × u32` LE): each entry is `(code_len << 16) | code` (`code_len in 1..16`; `0` fails closed `-1`).
- `state_io[24]` (`6 × u32` LE, read/write across consecutive blocks): `[0] byte_pos`, `[4] bit_buf`, `[8] bit_cnt` (`0..7`), `[12] dc_pred` (`i32`), `[16] flush` (`0` = keep pending bits, `1` = pad to byte boundary with `1`-bits), `[20] reserved`.
- Fails closed (`-1`) on `out_cap > 1 MiB`, `bit_cnt > 7`, `|dc_diff| >= 2048`, `|ac| >= 1024`, missing Huffman entry, or output buffer overflow.
