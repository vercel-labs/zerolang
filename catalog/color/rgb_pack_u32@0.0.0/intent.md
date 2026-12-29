# color/rgb_pack_u32@0.0.0

## x86_64

Pack 8-bit sRGB channels `(r, g, b)` (`0..255`) into an opaque 32-bit `0xFFRRGGBB` pixel value.

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = argb` (`0xFFRRGGBB`).
- Edge cases: `(0,0,0) -> 0xff000000`; `(255,255,255) -> 0xffffffff`; `(0x12,0x34,0x56) -> 0xff123456`.

## arm64

Pack 8-bit sRGB channels `(r, g, b)` (`0..255`) into an opaque 32-bit `0xFFRRGGBB` pixel value.

- ABI: `x0 = r`, `x1 = g`, `x2 = b` (`0..255`) -> `x0 = argb` (`0xFFRRGGBB`).
- Edge cases: `(0,0,0) -> 0xff000000`; `(255,255,255) -> 0xffffffff`; `(0x12,0x34,0x56) -> 0xff123456`.
