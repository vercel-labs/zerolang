# img/webp_vp8l_encode@0.0.0

Standards-compliant Lossless WebP (`RIFF WEBP` + `VP8L`) encoder emitting complete `.webp` files with Subtract-Green transform (`type 2`), 8-bit Color Cache (`256` entries), 2D LZ77 backward-reference matching (`dist=1` left & `dist=width` top), and Kraft-exact canonical prefix code trees (with 0-bit Simple 1-symbol Alpha tree when the image is fully opaque).

## Interface
`webp_vp8l_encode(rgba_in, rgba_len, cfg, dst, dst_cap, scratch) -> i64`
- `rgba_in` (`*const u8`, `rgba_len <= 1048576` / 1 MiB): RGBA8 input pixels (`width * height * 4 == rgba_len`).
- `cfg` (`*const u32[4]`): `[width (1..16384), height (1..16384), 0, 0]` with `width * height <= 262144`.
- `dst` (`*mut u8`, `dst_cap <= 2097152` / 2 MiB): output buffer receiving complete RIFF `WEBP` + `VP8L` file.
- `scratch` (`*mut u8[1024]`): caller-supplied 256 × `u32` 8-bit color cache, zeroed on entry.
- Returns total `.webp` file size (even-padded per RIFF) on success, or `-1` on invalid parameters or insufficient `dst_cap`.
