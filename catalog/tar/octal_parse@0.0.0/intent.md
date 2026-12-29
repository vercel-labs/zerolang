# tar/octal_parse@0.0.0

## x86_64

Parse a POSIX tar ASCII octal field `[buf, buf + len)` (optional leading spaces, 1..10 octal digits `'0'..'7'`, optional trailing NUL/space padding) into an unsigned integer (`0..1073741823`), or return `-1` if empty, malformed, or >10 digits.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1` or `0..1073741823`).
- Edge cases: `"0000644\0"`->`420`; `"  755 \0"`->`493`; `"7777777777"`->`1073741823`; 11 digits->`-1`; digit `'8'`->`-1`; `"   \0"`->`-1`; digit after space->`-1`.

## arm64

Parse a POSIX tar ASCII octal field `[buf, buf + len)` (optional leading spaces, 1..10 octal digits `'0'..'7'`, optional trailing NUL/space padding) into an unsigned integer (`0..1073741823`), or return `-1` if empty, malformed, or >10 digits.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1` or `0..1073741823`).
- Edge cases: `"0000644\0"`->`420`; `"  755 \0"`->`493`; `"7777777777"`->`1073741823`; 11 digits->`-1`; digit `'8'`->`-1`; `"   \0"`->`-1`; digit after space->`-1`.
