# path-arm64/has_ctrl_or_nul@0.0.0

Return `1` if `[path, path + len)` contains any ASCII control byte (`0x00..0x1F` or `0x7F` DEL), else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = has_ctrl` (`0 | 1`).
- Edge cases: `""` -> `0`; `"/usr/bin/zero"` -> `0`; `"a\nb"` -> `1`; `"a\0b"` -> `1`; `"a\x7fb"` -> `1`; UTF-8 bytes `>= 0x80` -> `0`.
