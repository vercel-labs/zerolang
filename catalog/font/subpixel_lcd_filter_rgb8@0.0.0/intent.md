# font/subpixel_lcd_filter_rgb8@0.0.0

Applies FreeType's 5-tap balanced energy-conserving FIR LCD subpixel filter (`[8, 77, 86, 77, 8]`, sum `256`, zero-padded at row borders) to a `3×`-horizontally oversampled grayscale subpixel coverage row (`n_bytes = 3 * width`, `width` in `[1..1024]`), producing an RGB8 subpixel-antialiased row (`out_rgb[i] = (8*a[i-2] + 77*a[i-1] + 86*a[i] + 77*a[i+1] + 8*a[i+2] + 128) >> 8`).

## Signature
`(src: ptr<u8>, n_bytes: u64, out_rgb: ptr<u8>) -> i64`
- `src` (`read`, `align: 1`, `n_bytes` in `[3, 3072]`, multiple of `3`): `3×`-oversampled subpixel coverage bytes.
- `out_rgb` (`write`, `align: 1`, `n_bytes`): filtered RGB8 subpixel output bytes.
- Returns pixel `width` (`n_bytes / 3`, `1..1024`) on success, or `-1` if `n_bytes` is out of range or not a multiple of `3`.
