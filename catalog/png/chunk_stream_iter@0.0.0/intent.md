# png/chunk_stream_iter@0.0.0

Validates an RFC 2083 PNG datastream end-to-end: checks the 8-byte PNG signature (`89 50 4e 47 0d 0a 1a 0a`), verifies exact IEEE CRC-32 (`0xEDB88320`) on every chunk (`[type(4) || data(len)]`), parses `IHDR` (width, height, bit depth, color type, compression, filter, interlace), extracts `PLTE` and `tRNS` into `aux_out[1024]`, records `gAMA` and `sRGB`, concatenates split `IDAT` chunks into `idat_out`, and enforces `IEND`.

- Signature: `(png_in, in_len, idat_out, idat_cap, aux_out[1024], info_out[48]) -> idat_total_bytes | -1`
- `aux_out[1024]`: `[0..767]` = `PLTE` bytes, `[768..1023]` = `tRNS` bytes (directly compatible with `png/plte_expand_rgba8@0.0.0`).
- `info_out[48]` (12 × little-endian `u32`): `[0] width`, `[4] height`, `[8] bit_depth`, `[12] color_type`, `[16] interlace`, `[20] plte_entries`, `[24] trns_len`, `[28] gama_u32`, `[32] srgb_intent (0xff if absent)`, `[36] idat_bytes`, `[40] chunk_count`, `[44] flags (bit0=PLTE, bit1=tRNS, bit2=gAMA, bit3=sRGB)`.
- Fails closed (`-1`) on bad signature, missing/invalid `IHDR`, any CRC-32 mismatch, truncated chunk, invalid `PLTE`/`tRNS`/`gAMA`/`sRGB`/`IEND` length, `IDAT` capacity overflow, or missing `IEND`.
- Unknown ancillary chunks (bit 5 of byte 0 set) are CRC-verified and skipped; unknown critical chunks (bit 5 clear) fail closed with `-1` per RFC 2083 §3.3.
