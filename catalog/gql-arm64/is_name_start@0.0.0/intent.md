# gql-arm64/is_name_start@0.0.0

Return `1` if byte `ch` (`0..255`) is a GraphQL §2.1.9 `NameStart` byte (`[A-Za-z_]`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'A'`, `'z'`, `'_'` -> `1`; `'0'`, `'$'`, `'-'`, `' '` -> `0`.
