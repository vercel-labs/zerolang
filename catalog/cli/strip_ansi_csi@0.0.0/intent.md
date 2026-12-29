# cli/strip_ansi_csi@0.0.0

## x86_64

Copy `src[0..len)` into disjoint writable `dst[0..len)` removing all ANSI CSI escape sequences (`ESC '[' ... <0x40..0x7E>`), preserving non-CSI escapes and leaving bytes past `out_len` untouched.

- ABI: `rdi = dst` (writable, span `rdx`), `rsi = src` (readable, span `rdx`, disjoint), `rdx = len` -> `rax = out_len`.
- Edge cases: `""` -> `""` (`0`); `"\x1b[31mred\x1b[0m"` -> `"red"` (`3`); `"\x1bX"` -> `"\x1bX"` (`2`); `"a\x1b"` -> `"a\x1b"` (`2`); `"\x1b\x1b[0ma"` -> `"\x1ba"` (`2`).

## arm64

Copy `src[0..len)` into disjoint writable `dst[0..len)` removing all ANSI CSI escape sequences (`ESC '[' ... <0x40..0x7E>`), preserving non-CSI escapes and leaving bytes past `out_len` untouched.

- ABI: `x0 = dst` (writable, span `x2`), `x1 = src` (readable, span `x2`, disjoint), `x2 = len` -> `x0 = out_len`.
- Edge cases: `""` -> `""` (`0`); `"\x1b[31mred\x1b[0m"` -> `"red"` (`3`); `"\x1bX"` -> `"\x1bX"` (`2`); `"a\x1b"` -> `"a\x1b"` (`2`); `"\x1b\x1b[0ma"` -> `"\x1ba"` (`2`).
