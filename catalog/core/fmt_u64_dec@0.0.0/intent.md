# core/fmt_u64_dec@0.0.0

## x86_64

Formats an unsigned 64-bit integer as minimal ASCII decimal into `dst`.

## Behavior

- Writes 1 to 20 ASCII decimal digits (`'0'..'9'`) into `dst[0 .. written-1]`.
- No NUL terminator, no sign, and no leading zeros (except `"0"` for `val == 0`).
- Returns `written` (`1..20`) in `rax`.
- Uses an exact shift-add division-by-10 recurrence (`divu10`, zero `div`/`mul` opcodes) so every instruction stays inside the `zerolang-leaf-v1` ISA allowlist.
- Reverses generated digits in place inside `dst[0 .. written-1]`; zero stack bytes used.

## arm64

## Behavior

Formats an unsigned 64-bit integer `val` (`x1`) as minimal ASCII decimal (`1..20` bytes, no NUL) into `dst` (`x0`) using AArch64 `udiv`/`msub` and in-place digit reversal, returning the byte count in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst` (write span 20 B), `x1 = val` -> `x0 = written` (`1..20`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 148 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fmt_u64_dec@0.0.0`.

## wasm32

Formats unsigned 64-bit `val` as minimal ASCII decimal (`1..20` bytes, no NUL) into `dst`, returning `written`.

- Export: `fmt_u64_dec` with signature `(i32 dst, i64 val) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `dst <= 65516` (20-byte span within the 65536-byte linear memory page). If `dst > 65516`, performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/fmt_u64_dec@0.0.0`.
