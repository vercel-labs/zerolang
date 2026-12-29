# gql/name_len@0.0.0

## x86_64

Return the byte length of the leading GraphQL §2.1.9 `Name` (`[A-Za-z_][A-Za-z0-9_]*`) in `[buf, buf + len)`, or `0` if absent.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nlen` (`0..len`).
- Edge cases: `"__typename {"` -> `10`; `"user2: ID"` -> `5`; `"123abc"` -> `0`; `"$var"` -> `0`; `""` -> `0`.

## arm64

Return the byte length of the leading GraphQL §2.1.9 `Name` (`[A-Za-z_][A-Za-z0-9_]*`) in `[buf, buf + len)`, or `0` if absent.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = nlen` (`0..len`).
- Edge cases: `"__typename {"` -> `10`; `"user2: ID"` -> `5`; `"123abc"` -> `0`; `"$var"` -> `0`; `""` -> `0`.
