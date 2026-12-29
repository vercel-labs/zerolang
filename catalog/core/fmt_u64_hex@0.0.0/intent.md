# core/fmt_u64_hex@0.0.0

## x86_64

Formats an unsigned 64-bit integer as minimal lowercase ASCII hexadecimal into `dst`.

## Behavior

- Writes 1 to 16 lowercase ASCII hex digits (`'0'..'9'`, `'a'..'f'`) into `dst[0 .. written-1]`.
- No `"0x"` prefix, no NUL terminator, and no leading zeros (except `"0"` for `val == 0`).
- Returns `written` (`1..16`) in `rax`.
- Writes only `dst[0 .. written-1]`; bytes past `written` are untouched.

## arm64

## Behavior

Formats an unsigned 64-bit integer `val` (`x1`) as minimal lowercase ASCII hexadecimal (`1..16` bytes, no prefix or NUL) into `dst` (`x0`), returning the byte count in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst` (write span 16 B), `x1 = val` -> `x0 = written` (`1..16`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 156 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fmt_u64_hex@0.0.0`.

## wasm32

Formats unsigned 64-bit `val` as minimal lowercase ASCII hexadecimal (`1..16` bytes, no prefix or NUL) into `dst`, returning `written`.

- Export: `fmt_u64_hex` with signature `(i32 dst, i64 val) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `dst <= 65520` (16-byte span within the 65536-byte linear memory page). If `dst > 65520`, performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/fmt_u64_hex@0.0.0`.
