# img/avif_isobmff_parse@0.0.0

Parse an ISO/IEC 23008-12 / AVIF v1.1.0 still-image ISO-BMFF container from `in_buf[0..in_len)` (`in_len` in `0..1048576`) across `x86_64`, `arm64`, and `wasm32`, designed to compose with `video/isobmff_box_hdr_parse@0.0.0` and `video/av1_obu_hdr_parse@0.0.0`.

- Signature: `(in_buf, in_len, info_out[64]) -> item_length | -1`.
- Validates leading `ftyp` box carrying an `avif` or `avis` brand (major or compatible), walks top-level ISO-BMFF boxes (standard 32-bit, `size == 0` to EOF, and 64-bit `largesize`), parses `meta` FullBox children (`pitm` v0/v1, `iloc` v0/v1/v2 with `construction_method` 0 or 1 and field widths `{0, 4, 8}`, `iprp` -> `ipco` -> `ispe`/`av1C`, `idat`), and locates the primary item AV1 OBU bitstream `[item_offset .. item_offset + item_length)` strictly within `in_buf[0..in_len)`.
- Writes 64 bytes (`16 × u32` LE) to `info_out[0..64)`: `[0] width`, `[4] height`, `[8] primary_item_id`, `[12] item_offset`, `[16] item_length`, `[20] av1c_offset`, `[24] av1c_length`, `[28] av1c_flags (profile | bit_depth<<8 | mono<<16 | sx<<17 | sy<<18 | csp<<19 | level<<24)`, `[32] mdat_offset`, `[36] mdat_length`, `[40] brand_flags (avif=1, mif1=2, miaf=4, avis=8)`, `[44] idat_offset`, `[48] idat_length`, `[52..60] 0`.
- Fails closed (`-1`) on truncated/non-AVIF containers, invalid box/iloc sizes, missing `pitm`/`iloc`/primary item, unsupported `construction_method`, or out-of-bounds item extents.
