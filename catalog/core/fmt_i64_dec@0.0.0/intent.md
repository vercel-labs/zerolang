# core/fmt_i64_dec@0.0.0

## x86_64

Formats a two's-complement signed 64-bit integer as minimal ASCII decimal into `dst`.

## Behavior

- For negative values, emits leading `'-'` followed by the unsigned magnitude digits (handling `INT64_MIN = -9223372036854775808` cleanly via two's-complement `neg` into unsigned magnitude `0x8000000000000000`).
- Writes 1 to 21 ASCII bytes into `dst[0 .. written-1]`, with no NUL terminator and no leading zeros.
- Returns `written` (`1..21`) in `rax`.
- Uses the exact shift-add `divu10` recurrence (no `div`/`mul`) and in-place digit reversal with zero stack bytes.
- `contract.json` sets `val.min = -9007199254740991` and `val.max = "profile.max_tracked"` due to the v1 JSON safe-integer schema limit; runtime handles the full signed 64-bit range `[-2^63, 2^63 - 1]`.

## arm64

## Behavior

Formats a two's-complement signed 64-bit integer `val` (`x1`) as minimal ASCII decimal (`1..21` bytes, leading `'-'` for negatives including `INT64_MIN`, no NUL) into `dst` (`x0`), returning the byte count in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst` (write span 21 B), `x1 = val` -> `x0 = written` (`1..21`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 172 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fmt_i64_dec@0.0.0`.

## wasm32

Formats signed 64-bit `val` as minimal ASCII decimal (`1..21` bytes, leading `'-'` for negatives including `INT64_MIN`, no NUL) into `dst`, returning `written`.

- Export: `fmt_i64_dec` with signature `(i32 dst, i64 val) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `dst <= 65515` (21-byte span within the 65536-byte linear memory page). If `dst > 65515`, performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/fmt_i64_dec@0.0.0`.
