# img/fmt_ppm_header@0.0.0

Formats a binary Netpbm P6 PPM header (`P6\n<width> <height>\n255\n`) into `dst`.

## Behavior

- Writes 11 to 21 ASCII bytes into `dst[0 .. written-1]` with no NUL terminator.
- Returns `written` in `rax`.
- Uses exact reciprocal multiplication (`(n * 52429) >> 19`, exact for all `0 <= n <= 65535`) so zero `div` instructions appear.
