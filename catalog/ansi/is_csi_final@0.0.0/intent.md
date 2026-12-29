# ansi/is_csi_final@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is an ECMA-48 §5.4 CSI final byte (`0x40..0x7e`, `'@'..'~'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'@'` (`0x40`), `'m'` (`0x6d`), `'~'` (`0x7e`) -> `1`; `'?'` (`0x3f`), DEL (`0x7f`), `0x80` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is an ECMA-48 §5.4 CSI final byte (`0x40..0x7e`, `'@'..'~'`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'@'` (`0x40`), `'m'` (`0x6d`), `'~'` (`0x7e`) -> `1`; `'?'` (`0x3f`), DEL (`0x7f`), `0x80` -> `0`.
