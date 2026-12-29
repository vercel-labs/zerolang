# json/string_end@0.0.0

## x86_64

Scan an RFC 8259 JSON string starting with `"` (`0x22`) at `buf[0..len)`, rejecting unescaped control bytes `< 0x20` and invalid escapes while validating `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` (4 ASCII hex digits). Returns the byte offset immediately after the closing quote (`2..len`), or `-1` if invalid or unterminated.

## arm64

Scan an RFC 8259 JSON string starting with `"` (`0x22`) at `buf[0..len)`, rejecting unescaped control bytes `< 0x20` and invalid escapes while validating `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` (4 ASCII hex digits). Returns the byte offset immediately after the closing quote (`2..len`), or `-1` if invalid or unterminated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `end_offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 240 bytes.
- Parity counterpart of `json/string_end@0.0.0`.

## wasm32

Scan an RFC 8259 JSON string at `[buf, buf + len)` validating control bytes and escapes (`\uXXXX` included), returning the offset after the closing quote or `-1`.

- Export: `string_end` with signature `(i32 buf, i32 len) -> i32 end_offset` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/string_end@0.0.0`.
