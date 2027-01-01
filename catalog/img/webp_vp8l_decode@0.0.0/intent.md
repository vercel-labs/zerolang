# img/webp_vp8l_decode@0.0.0

Lossless WebP (`RIFF WEBP` + `VP8L`) decoder supporting RIFF/VP8L container validation, Simple (1/2-symbol) and Normal (code-length-code + RLE 16/17/18 + Kraft-validated up to 15-bit) canonical prefix code trees, 1..11-bit Color Cache, full LZ77 backward-reference decoding with the full 120-entry VP8L 2D spatial distance map, Subtract-Green (`type 2`), and Color-Indexing 1/2/4/8-bpp Palette (`type 3`) transforms. Fails closed (`-1`) on invalid RIFF/VP8L headers, non-zero version, invalid Kraft sum, out-of-range back-references, or unsupported transforms (`type 0/1`) / meta-Huffman.

## Interface
`webp_vp8l_decode(in_buf, in_len, out_rgba, out_cap, out_info, scratch) -> i64`
- `in_buf` (`*const u8`, `in_len <= 1048576` / 1 MiB): complete RIFF `WEBP` + `VP8L` file bytes.
- `out_rgba` (`*mut u8`, `out_cap <= 1048576` / 1 MiB): output RGBA8 buffer (`width * height * 4 <= out_cap`).
- `out_info` (`*mut u32[4]`): receives `[width, height, alpha_is_used, num_transforms]`.
- `scratch` (`*mut u8[65536]`): caller-supplied 64 KiB workspace for 5 canonical prefix trees, 1..11-bit color cache, 120-entry 2D distance map, and palette table.
- Returns `width * height * 4` (decoded RGBA byte count) on success, or `-1` on any error.
