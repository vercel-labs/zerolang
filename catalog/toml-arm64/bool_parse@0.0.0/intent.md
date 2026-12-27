# toml-arm64/bool_parse@0.0.0

Parse a strict lowercase TOML v1.0.0 boolean token `[buf, buf + len)`: return `1` for `"true"`, `0` for `"false"`, and `-1` for any other input (including capitalized `"True"`/`"FALSE"`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = value` (`-1 | 0 | 1`).
- Edge cases: `"true"` -> `1`; `"false"` -> `0`; `"True"` -> `-1`; `"FALSE"` -> `-1`; `"1"` -> `-1`; `""` -> `-1`.
