# core/parse_i64_dec@0.0.0

## x86_64

Parses an ASCII signed decimal byte slice `buf[0 .. len-1]` into a two's-complement signed 64-bit integer with exact overflow and error reporting.

## Behavior

- Accepts an optional single leading `'-'` or `'+'`, followed by 1 or more ASCII decimal digits (`'0'..'9'`).
- Strict full-slice parse: whitespace, double signs, and trailing bytes are rejected.
- Leading zeros are accepted without triggering false overflow.
- Status codes in `rdx`:
  - `0`: OK (`rax` = parsed `int64_t`, `rcx` = `len`)
  - `1`: ERR_EMPTY (`len == 0`, or lone `"-"` / `"+"` with no digits; `rax` = `0`, `rcx` = 0 or 1)
  - `2`: ERR_INVALID_DIGIT (`rax` = `0`, `rcx` = index of first non-digit byte)
  - `3`: ERR_OVERFLOW (value outside `[-9223372036854775808, 9223372036854775807]`, `rax` = `0`, `rcx` = index of overflowing digit)

## Edge cases and rulings

- `"-9223372036854775808"` (`INT64_MIN`) succeeds with `rax = 0x8000000000000000`.
- `"-9223372036854775809"` and `"9223372036854775808"` return `status = 3`.
- `"-0"` and `"+0"` succeed with `rax = 0`.
- `contract.json` sets `val.min = -9007199254740991` and `val.max = "profile.max_tracked"` due to the v1 JSON safe-integer schema limit; runtime handles the full signed 64-bit range `[-2^63, 2^63 - 1]`.

## arm64

## Behavior

Strictly parses an optional leading `'+'`/`'-'` plus ASCII decimal digits from `buf[0 .. len-1]` (`x0`, `x1`) into a signed 64-bit integer, returning `val` in `x0`, status in `x1` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`), and `consumed` index in `x2`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = val`, `x1 = status`, `x2 = consumed`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 204 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/parse_i64_dec@0.0.0`.

## wasm32

Strictly parses optional `'+'`/`'-'` plus ASCII decimal digits from `[buf, buf + len)` into a signed 64-bit integer, writing `val` (`i64` LE at `out_ptr+0`) and `consumed` (`i32` LE at `out_ptr+8`) and returning `status` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`).

- Export: `parse_i64_dec` with signature `(i32 buf, i32 len, i32 out_ptr) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` and `[out_ptr, out_ptr + 12)` within the 65536-byte linear memory page with `len <= 4096`. If out of range, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/parse_i64_dec@0.0.0`.
