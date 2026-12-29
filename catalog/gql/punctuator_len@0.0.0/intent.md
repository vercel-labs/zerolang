# gql/punctuator_len@0.0.0

## x86_64

Return the byte length of a leading GraphQL §2.1.8 `Punctuator` in `[buf, buf + len)`: `3` for spread `"..."`, `1` for any single-byte punctuator (`! $ & ( ) : = @ [ ] { | }`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = plen` (`0 | 1 | 3`).
- Edge cases: `"...on User"` -> `3`; `".."` -> `0`; `"!"`, `"$id"`, `"@dir"`, `"{"`, `"|"`, `"}"` -> `1`; `"query"`, `""` -> `0`.

## arm64

Return the byte length of a leading GraphQL §2.1.8 `Punctuator` in `[buf, buf + len)`: `3` for spread `"..."`, `1` for any single-byte punctuator (`! $ & ( ) : = @ [ ] { | }`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = plen` (`0 | 1 | 3`).
- Edge cases: `"...on User"` -> `3`; `".."` -> `0`; `"!"`, `"$id"`, `"@dir"`, `"{"`, `"|"`, `"}"` -> `1`; `"query"`, `""` -> `0`.
