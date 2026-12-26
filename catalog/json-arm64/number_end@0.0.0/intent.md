# json-arm64/number_end@0.0.0

Scan an RFC 8259 JSON number (`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`) starting at `buf[0..len)`, stopping at EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`). Returns the byte offset immediately after the number (`1..len`), or `-1` if invalid.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `end_offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 380 bytes.
- Parity counterpart of `json/number_end@0.0.0`.
