# jpeg/huffman_mcu_decode@0.0.0

Decodes one baseline JPEG 8×8 quantized DCT block (`64 × i16` LE in natural row-major 8×8 order) from entropy-coded scan bytes with exact `0xFF00` byte unstuffing, DC DPCM prediction, AC RLE (`EOB`, `ZRL`), and ITU-T T.81 `EXTEND` sign decoding across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(scan_in, scan_len, dc_tbl[400], ac_tbl[400], state_io[24], block_out[128]) -> 0 | -1`
- `dc_tbl` / `ac_tbl`: 400-byte tables produced by `jpeg/huffman_table_build@0.0.0`.
- `state_io[24]` (`6 × u32` LE, read/write across consecutive blocks): `[0] byte_pos`, `[4] bit_buf`, `[8] bit_cnt`, `[12] dc_pred` (`i32`), `[16] flags`, `[20] reserved`.
- Fails closed (`-1`) on truncated bitstream, unescaped `0xFF` marker (`!= 0xFF00`), invalid Huffman code, DC `size > 11`, AC `size > 10`, or AC index overflow `>= 64`.
