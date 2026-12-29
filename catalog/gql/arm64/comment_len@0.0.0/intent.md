# gql-arm64/comment_len@0.0.0

Return the byte length of a GraphQL §2.1.4 `'#'` comment at `[buf, buf + len)` up to (excluding) the first LF (`0x0a`) or CR (`0x0d`), or `0` if empty or not starting with `'#'`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = clen` (`0..len`).
- Edge cases: `""` -> `0`; `"# hi\nnext"` -> `4`; `"# hi\r\n"` -> `4`; `"# eof"` -> `5`; `"query"` -> `0`.
