# xml/is_name_start@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is an ASCII XML 1.0 §2.3 `NameStartChar` (`':'`, `'_'`, `'A'..'Z'`, or `'a'..'z'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'A'`, `'z'`, `':'`, `'_'` -> `1`; `'0'`, `'-'`, `'.'`, `'<'`, `0x80` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is an ASCII XML 1.0 §2.3 `NameStartChar` (`':'`, `'_'`, `'A'..'Z'`, or `'a'..'z'`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'A'`, `'z'`, `':'`, `'_'` -> `1`; `'0'`, `'-'`, `'.'`, `'<'`, `0x80` -> `0`.
