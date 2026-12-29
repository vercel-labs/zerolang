# csv/needs_quoting@0.0.0

## x86_64

Return `1` if raw CSV field `[field, field + len)` requires RFC 4180 double-quoting (contains `','`, `'"'`, CR `0x0D`, or LF `0x0A`), else `0`.

- ABI: `rdi = field` (readable, span `rsi`), `rsi = len` -> `rax = needs_quote` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `"a,b"`, `"a\"b"`, `"a\nb"`, `"a\rb"` -> `1`.

## arm64

Return `1` if raw CSV field `[field, field + len)` requires RFC 4180 double-quoting (contains `','`, `'"'`, CR `0x0D`, or LF `0x0A`), else `0`.

- ABI: `x0 = field` (readable, span `x1`), `x1 = len` -> `x0 = needs_quote` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `"a,b"`, `"a\"b"`, `"a\nb"`, `"a\rb"` -> `1`.
