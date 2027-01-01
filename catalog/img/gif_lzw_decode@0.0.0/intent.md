# img/gif_lzw_decode@0.0.0

Complete GIF89a variable-width LSB-first LZW decoder (`min_code_size` 2..8, dynamic 3..12-bit code growth, `CLEAR` / `EOI` / `KwKwK` special case, 4096-entry dictionary in caller-provided 16 KiB scratch buffer) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(in_buf, in_len, out_idx, out_cap, min_code_size, scratch[16384]) -> bytes_written | -1`
- `scratch[16384]` layout: `[0..8191] u16 prefix[4096]`, `[8192..12287] u8 suffix[4096]`, `[12288..16383] u8 stack[4096]`.
- Fails closed (`-1`) on `min_code_size < 2 || > 8`, `in_len > 4 MiB`, `out_cap > 16 MiB`, invalid code (`> next_code` or `>= 4096`), first code after `CLEAR` not `< clear_code`, truncated stream without `EOI`, or output buffer overflow.
- Bit-exact with CompuServe GIF89a Appendix F and lossless round-trip with `img/gif_lzw_encode@0.0.0`.
