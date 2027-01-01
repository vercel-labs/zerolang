# jpeg/prog_scan_decode@0.0.0

ITU-T T.81 Annex G Progressive JPEG (`SOF2`) block decoder supporting all four progressive scan modes (DC first, DC successive-approximation refinement, AC first with `EOBn` runs & `ZRL`, and AC successive-approximation refinement with nonzero-coefficient bit refinement) with exact `0xFF00` byte unstuffing across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(scan_in, scan_len, huff_tbl[400], state_io[32], block_io[128], cfg[24]) -> 0 | -1`
- `state_io[32]` (`8 × u32` LE, read/write across consecutive blocks in a scan): `[0] byte_pos`, `[4] bit_buf`, `[8] bit_cnt`, `[12] dc_pred` (`i32`), `[16] eob_run`, `[20..31]` reserved.
- `block_io[128]`: `64 × i16` LE natural row-major 8×8 coefficient block (preserved and accumulated across multiple progressive scans).
- `cfg[24]` (`6 × u32` LE): `[0] ss`, `[4] se`, `[8] ah`, `[12] al`, `[16] flags`, `[20] reserved`.
- Fails closed (`-1`) on invalid spectral range (`ss > se` or `se > 63`), invalid DC/AC band mix (`ss == 0 && se != 0`), invalid successive-approximation delta (`ah > 0 && ah != al + 1`), illegal AC refinement symbol (`s > 1`), unescaped `0xFF` markers, or truncated entropy streams.
