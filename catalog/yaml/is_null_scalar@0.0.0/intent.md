# yaml/is_null_scalar@0.0.0

## x86_64

Return `1` if `[val, val + len)` is a YAML 1.2 Core Schema §10.2.1.1 null scalar (`""`, `"~"`, `"null"`, `"Null"`, or `"NULL"`), else `0`.

- ABI: `rdi = val` (readable, span `rsi`), `rsi = len` -> `rax = is_null` (`0 | 1`).
- Edge cases: `""`, `"~"`, `"null"`, `"Null"`, `"NULL"` -> `1`; `"nUlL"`, `"nil"`, `"none"`, `"~~"` -> `0`.

## arm64

Return `1` if `[val, val + len)` is a YAML 1.2 Core Schema §10.2.1.1 null scalar (`""`, `"~"`, `"null"`, `"Null"`, or `"NULL"`), else `0`.

- ABI: `x0 = val` (readable, span `x1`), `x1 = len` -> `x0 = is_null` (`0 | 1`).
- Edge cases: `""`, `"~"`, `"null"`, `"Null"`, `"NULL"` -> `1`; `"nUlL"`, `"nil"`, `"none"`, `"~~"` -> `0`.
