# color/rgb_hex_parse@0.0.0

## x86_64

Parse a CSS `#RRGGBB` or shorthand `#RGB` (expanding each nibble `n` to `nn`) hex color into a packed 24-bit `0x00RRGGBB` integer (`0..16777215`), or `-1` if invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = rgb` (`-1` or `0..0xffffff`).
- Edge cases: `"#000"` -> `0`; `"#fff"` -> `0xffffff`; `"#f0a"` -> `0xff00aa`; `"#1a2B3c"` -> `0x1a2b3c`; `"#1234"`, `"1a2b3c"`, `"#123g56"`, `""` -> `-1`.

## arm64

Parse a CSS `#RRGGBB` or shorthand `#RGB` (expanding each nibble `n` to `nn`) hex color into a packed 24-bit `0x00RRGGBB` integer (`0..16777215`), or `-1` if invalid.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = rgb` (`-1` or `0..0xffffff`).
- Edge cases: `"#000"` -> `0`; `"#fff"` -> `0xffffff`; `"#f0a"` -> `0xff00aa`; `"#1a2B3c"` -> `0x1a2b3c`; `"#1234"`, `"1a2b3c"`, `"#123g56"`, `""` -> `-1`.
