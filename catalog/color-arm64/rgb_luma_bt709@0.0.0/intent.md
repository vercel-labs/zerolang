# color-arm64/rgb_luma_bt709@0.0.0

Compute integer ITU-R BT.709 relative luminance `(54*r + 183*g + 19*b) >> 8` (`0..255`) from 8-bit sRGB channels `(r, g, b)`.

- ABI: `x0 = r`, `x1 = g`, `x2 = b` (`0..255`) -> `x0 = luma` (`0..255`).
- Edge cases: `(0,0,0) -> 0`; `(255,255,255) -> 255`; `(255,0,0) -> 53`; `(0,255,0) -> 182`; `(0,0,255) -> 18`; `(128,128,128) -> 128`.
