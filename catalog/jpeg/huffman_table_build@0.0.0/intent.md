# jpeg/huffman_table_build@0.0.0

Builds an ITU-T T.81 canonical JPEG Huffman decode table (`count[17]`, `first_code[17]`, `first_idx[17]`, `total_syms`, `huffval[256]`) from DHT `BITS[16]` and `HUFFVAL[vals_len]` with exact 16-bit Kraft inequality validation across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(bits_in[16], vals_in, vals_len, tbl_out[400]) -> total_syms (0..256) | -1`
- `tbl_out[400]` layout: `[0..33]` = `u16 count[17]` (`count[0]=0`, `count[l]=bits_in[l-1]` for `l=1..16`), `[34..67]` = `u16 first_code[17]`, `[68..101]` = `u16 first_idx[17]`, `[102..103]` = `u16 total_syms`, `[104..143]` = zero padding, `[144..399]` = `u8 huffval[256]`.
- Fails closed (`-1`) on `vals_len > 256`, `total_syms > vals_len`, `total_syms > 256`, or oversubscribed Kraft sum `sum_{l=1..16} (count[l] << (16 - l)) > 65536`.
