# ansi/is_csi_param@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is an ECMA-48 §5.4 CSI parameter byte (`0x30..0x3f`, `'0'..'?'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'0'` (`0x30`), `';'` (`0x3b`), `'?'` (`0x3f`) -> `1`; `'/'` (`0x2f`), `'@'` (`0x40`), `'m'` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is an ECMA-48 §5.4 CSI parameter byte (`0x30..0x3f`, `'0'..'?'`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'0'` (`0x30`), `';'` (`0x3b`), `'?'` (`0x3f`) -> `1`; `'/'` (`0x2f`), `'@'` (`0x40`), `'m'` -> `0`.
