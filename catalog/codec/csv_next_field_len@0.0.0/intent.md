# codec/csv_next_field_len@0.0.0

## x86_64

Return the byte length of the next RFC 4180 CSV field at the start of `[buf, buf + len)` (unquoted up to `,`/`\r`/`\n`/EOF, or quoted `"..."` with escaped `""` quotes followed by `,`/`\r`/`\n`/EOF), or `-1` on an unclosed or malformed quoted field.

- ABI: `rdi = buf`, `rsi = len` -> `rax = field_len (-1 | 0..len)`.

## arm64

## Behavior

Return the byte length of the next RFC 4180 CSV field at `[buf, buf + len)` (`x0`, `x1`) (unquoted up to `,`/`\r`/`\n`/EOF, or quoted `"..."` with escaped `""` quotes followed by `,`/`\r`/`\n`/EOF), or `-1` on an unclosed or malformed quoted field.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = field_len (-1 | 0..len)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 200 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `codec/csv_next_field_len@0.0.0`.

## wasm32

Return the byte length of the next RFC 4180 CSV field at `[buf, buf + len)` (unquoted or quoted with `""` escapes), or `-1` on an unclosed or malformed quoted field.

- Export: `csv_next_field_len` with signature `(i32 buf, i32 len) -> i32 field_len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `codec/csv_next_field_len@0.0.0`.
