# img/gif_lzw_encode@0.0.0

Complete GIF89a variable-width LSB-first LZW encoder (`min_code_size` 2..8, dynamic 3..12-bit code growth, automatic `CLEAR` emission on 4096-entry dictionary fill, `EOI` trailer, generation-tagged 8192-slot open-addressing hash table in caller-provided 64 KiB scratch) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(in_idx, in_len, out_buf, out_cap, min_code_size, scratch[65536]) -> bytes_written | -1`
- Fails closed (`-1`) on `min_code_size < 2 || > 8`, `in_len > 4 MiB`, `out_cap > 8 MiB`, input index `>= (1 << min_code_size)`, or output buffer overflow.
- Produces valid CompuServe GIF89a Appendix F LZW bitstreams that round-trip losslessly through `img/gif_lzw_decode@0.0.0`.
