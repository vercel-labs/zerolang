# jpeg/marker_scan_parse@0.0.0

Parses an ITU-T T.81 JPEG byte stream (`SOI`, multi-table 8/16-bit `DQT` de-zigzagged into natural 8×8 order, multi-table DC/AC `DHT`, `DRI`, `SOF0`/`SOF2`, `APP0..15`/`COM`, and `SOS` entropy scan framing with `0xFF00` & `RST0..7` skipping) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(jpeg_in, in_len, tables_out[2816], info_out[96]) -> scan_len | -1`
- `tables_out[2816]`: `[0..511]` = 4 × 64 `u16` LE natural-order DQT tables (`0..3`); `[512 + slot*288 ..]` (`slot = tc*4 + th`, `0..3`=DC, `4..7`=AC) = `BITS[16]` + `HUFFVAL[256]` + `u32 vals_len` + `u32 present`.
- `info_out[96]` (`24 × u32` LE): `width`, `height`, `precision`, `n_comp`, `is_progressive`, `restart_interval`, `scan_off`, `scan_len`, `ss`, `se`, `ah`, `al`, 3 × `(comp_id, hv_samp, (q<<16)|(dc<<8)|ac)`, `dqt_mask`, `dht_dc_mask`, `dht_ac_mask`.
- Fails closed (`-1`) on missing SOI, truncated markers, unsupported SOF/arithmetic markers, invalid table IDs, or unterminated entropy scans.
