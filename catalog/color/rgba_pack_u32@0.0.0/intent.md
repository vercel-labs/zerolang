# color/rgba_pack_u32@0.0.0

Pack 8-bit sRGB channels and alpha `(r, g, b, a)` (`0..255`) into a 32-bit `0xAARRGGBB` pixel value.

- ABI: `rdi = r`, `rsi = g`, `rdx = b`, `rcx = a` (`0..255`) -> `rax = argb` (`0xAARRGGBB`).
- Edge cases: `(0,0,0,0) -> 0`; `(255,255,255,255) -> 0xffffffff`; `(0x12,0x34,0x56,0x80) -> 0x80123456`.
