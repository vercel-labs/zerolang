# gql/skip_ignored@0.0.0

Return the byte offset of the first byte in `[buf, buf + len)` that is not GraphQL §2.1.7 whitespace or insignificant comma (`SP`, `HTAB`, `LF`, `CR`, `','`).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`0..len`).
- Edge cases: `""` -> `0`; `" ,\t\r\nquery"` -> `5`; `",,,"` -> `3`; `"# comment"` -> `0` (stops at `'#'`).
