# color/rgb_is_dark@0.0.0

## x86_64

Return `1` if sRGB `(r, g, b)` is dark under ITU-R BT.709 integer luminance (`54*r + 183*g + 19*b < 32768`, i.e., luma `< 128`), else `0`.

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = is_dark` (`0 | 1`).
- Edge cases: black `(0,0,0)`, red `(255,0,0)`, blue `(0,0,255)`, gray `(127,127,127)` -> `1`; white `(255,255,255)`, green `(0,255,0)`, gray `(128,128,128)` -> `0`.

## arm64

Return `1` if sRGB `(r, g, b)` is dark under ITU-R BT.709 integer luminance (`54*r + 183*g + 19*b < 32768`, i.e., luma `< 128`), else `0`.

- ABI: `x0 = r`, `x1 = g`, `x2 = b` (`0..255`) -> `x0 = is_dark` (`0 | 1`).
- Edge cases: black `(0,0,0)`, red `(255,0,0)`, blue `(0,0,255)`, gray `(127,127,127)` -> `1`; white `(255,255,255)`, green `(0,255,0)`, gray `(128,128,128)` -> `0`.
