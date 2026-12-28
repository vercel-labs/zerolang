# color/rgb_pack_u32@0.0.0

Pack 8-bit sRGB channels `(r, g, b)` (`0..255`) into an opaque 32-bit `0xFFRRGGBB` pixel value.

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = argb` (`0xFFRRGGBB`).
- Edge cases: `(0,0,0) -> 0xff000000`; `(255,255,255) -> 0xffffffff`; `(0x12,0x34,0x56) -> 0xff123456`.
