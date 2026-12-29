# sql/ident_valid@0.0.0

Return `1` if `[buf, buf + len)` is a valid non-empty unquoted SQL identifier (`^[A-Za-z_][A-Za-z0-9_$]*$`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"users"`, `"_id_1"`, `"v$session"` -> `1`; `"1col"`, `"$col"`, `"a-b"`, `"a;DROP"` -> `0`.
