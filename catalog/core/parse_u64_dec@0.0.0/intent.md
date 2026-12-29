# core/parse_u64_dec@0.0.0

## x86_64

Parses an ASCII decimal byte slice `buf[0 .. len-1]` into an unsigned 64-bit integer with exact overflow and error reporting.

## Behavior

- Requires 1 or more ASCII decimal digits (`'0'..'9'`).
- Strict full-slice parse: signs, whitespace, underscores, and trailing bytes are rejected as invalid digits.
- Leading zeros are accepted without triggering false overflow.
- Status codes in `rdx`:
  - `0`: OK (`rax` = parsed `uint64_t`, `rcx` = `len`)
  - `1`: ERR_EMPTY (`len == 0`, `rax` = `0`, `rcx` = `0`)
  - `2`: ERR_INVALID_DIGIT (`rax` = `0`, `rcx` = index of first non-digit byte)
  - `3`: ERR_OVERFLOW (value exceeds `18446744073709551615`, `rax` = `0`, `rcx` = index of overflowing digit)

## Edge cases and rulings

- Exact boundary: `"18446744073709551615"` succeeds (`0xffffffffffffffff`); `"18446744073709551616"` returns `status = 3, consumed = 19`.
- `"0"` and `"00000000000000000000000"` succeed with `val = 0`.
- `contract.json` declares `val` as the full unsigned 64-bit range (`max = "profile.max_u64"`) and `consumed` as bounded by `len` (`max_param = "rsi"`); the runtime returns full `[0, 2^64 - 1]` values.

## arm64

## Behavior

Strictly parses an ASCII decimal slice `buf[0 .. len-1]` (`x0`, `x1`) into an unsigned 64-bit integer, returning `val` in `x0`, status in `x1` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`), and `consumed` index in `x2`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = val`, `x1 = status`, `x2 = consumed`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 144 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/parse_u64_dec@0.0.0`.

## wasm32

Strictly parses ASCII decimal `[buf, buf + len)` into an unsigned 64-bit integer, writing `val` (`i64` LE at `out_ptr+0`) and `consumed` (`i32` LE at `out_ptr+8`) and returning `status` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`).

- Export: `parse_u64_dec` with signature `(i32 buf, i32 len, i32 out_ptr) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` and `[out_ptr, out_ptr + 12)` within the 65536-byte linear memory page with `len <= 4096`. If out of range, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/parse_u64_dec@0.0.0`.
