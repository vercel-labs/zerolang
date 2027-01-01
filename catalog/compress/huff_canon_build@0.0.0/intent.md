# compress/huff_canon_build@0.0.0

Builds an RFC 1951 §3.2.2 canonical Huffman decode table (`count[16]`, `first_code[16]`, `first_sym[16]`, `cursor[16]`, `syms[320]` — all little-endian `u16`s in a 768-byte caller-owned `table_out` buffer) from an array of `n_syms` (`1..320`) `u8` bit lengths (`0..15`), validating the Kraft inequality (`sum(count[l] << (15 - l)) <= 32768`) and failing closed with `-1` on invalid symbol count, any length `> 15`, or oversubscribed trees.

- `lengths`: `read` `n_syms` bytes (`u8` code lengths `0..15`).
- `n_syms`: `1..320`.
- `table_out`: `readwrite` `768` bytes (`[0..31] count[16]`, `[32..63] first_code[16]`, `[64..95] first_sym[16]`, `[96..127] cursor[16]`, `[128..767] syms[320]`).
- Returns total assigned non-zero symbols (`0..320`), or `-1` on error.
