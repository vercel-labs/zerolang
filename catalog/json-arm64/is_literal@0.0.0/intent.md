# json-arm64/is_literal@0.0.0

Match an exact RFC 8259 keyword literal at the start of `[buf, buf + len)` followed by EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`): returns `1` for `true`, `2` for `false`, `3` for `null`, or `0` otherwise.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `literal_kind`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 204 bytes.
- Parity counterpart of `json/is_literal@0.0.0`.
