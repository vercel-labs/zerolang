# toml/classify_line@0.0.0

## x86_64

Classify a TOML line `[line, line + len)` after leading SP/HTAB: `0` for blank or `#` comment, `1` for `[table]` header, `2` for `[[array_table]]` header, `3` for key-value or other statement.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..3`).
- Edge cases: `""` -> `0`; `"  # note"` -> `0`; `"  \n"` -> `0`; `"[pkg]"` -> `1`; `"  [[bin]]"` -> `2`; `"["` -> `1`; `"name = 'zero'"` -> `3`.

## arm64

Classify a TOML line `[line, line + len)` after leading SP/HTAB: `0` for blank or `#` comment, `1` for `[table]` header, `2` for `[[array_table]]` header, `3` for key-value or other statement.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..3`).
- Edge cases: `""` -> `0`; `"  # note"` -> `0`; `"  \n"` -> `0`; `"[pkg]"` -> `1`; `"  [[bin]]"` -> `2`; `"["` -> `1`; `"name = 'zero'"` -> `3`.
