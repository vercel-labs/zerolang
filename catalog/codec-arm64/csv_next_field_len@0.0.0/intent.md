# codec-arm64/csv_next_field_len@0.0.0

## Behavior

Return the byte length of the next RFC 4180 CSV field at `[buf, buf + len)` (`x0`, `x1`) (unquoted up to `,`/`\r`/`\n`/EOF, or quoted `"..."` with escaped `""` quotes followed by `,`/`\r`/`\n`/EOF), or `-1` on an unclosed or malformed quoted field.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = field_len (-1 | 0..len)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 200 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `codec/csv_next_field_len@0.0.0`.
