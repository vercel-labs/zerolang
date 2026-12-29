# yaml/indent_spaces@0.0.0

## x86_64

Count leading ASCII space (`0x20`) indentation bytes in YAML `[line, line + len)`, returning `-1` if an illegal leading HTAB (`0x09`) appears immediately after leading spaces (YAML 1.2 §6.1).

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = indent` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `"key: val"` -> `0`; `"  item"` -> `2`; `"    "` -> `4`; `"\tkey"`, `"  \tkey"` -> `-1`.

## arm64

Count leading ASCII space (`0x20`) indentation bytes in YAML `[line, line + len)`, returning `-1` if an illegal leading HTAB (`0x09`) appears immediately after leading spaces (YAML 1.2 §6.1).

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = indent` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `"key: val"` -> `0`; `"  item"` -> `2`; `"    "` -> `4`; `"\tkey"`, `"  \tkey"` -> `-1`.
