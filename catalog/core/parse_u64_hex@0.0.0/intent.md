# core/parse_u64_hex@0.0.0

## x86_64

Parses an ASCII hexadecimal byte slice `buf[0 .. len-1]` into an unsigned 64-bit integer with exact overflow and error reporting.

## Behavior

- Accepts 1 or more ASCII hex digits (`'0'..'9'`, `'a'..'f'`, `'A'..'F'`).
- Strict full-slice parse: `"0x"` prefix, signs, whitespace, and non-hex bytes are rejected as `ERR_INVALID_DIGIT`.
- Leading zeros are accepted without triggering false overflow.
- Status codes in `rdx`:
  - `0`: OK (`rax` = parsed `uint64_t`, `rcx` = `len`)
  - `1`: ERR_EMPTY (`len == 0`, `rax` = `0`, `rcx` = `0`)
  - `2`: ERR_INVALID_DIGIT (`rax` = `0`, `rcx` = index of first non-hex byte)
  - `3`: ERR_OVERFLOW (value exceeds `0xffffffffffffffff`, `rax` = `0`, `rcx` = index of overflowing digit)

## Limits

- `contract.json` declares `val` as the full unsigned 64-bit range (`max = "profile.max_u64"`) and `consumed` as bounded by `len` (`max_param = "rsi"`); the runtime returns full `[0, 2^64 - 1]` values.

## arm64

## Behavior

Strictly parses ASCII hexadecimal digits (`0-9`, `a-f`, `A-F`) from `buf[0 .. len-1]` (`x0`, `x1`) into an unsigned 64-bit integer, returning `val` in `x0`, status in `x1` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`), and `consumed` index in `x2`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = val`, `x1 = status`, `x2 = consumed`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 136 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/parse_u64_hex@0.0.0`.

## wasm32

Strictly parses ASCII hexadecimal digits (`0-9`, `a-f`, `A-F`) from `[buf, buf + len)` into an unsigned 64-bit integer, writing `val` (`i64` LE at `out_ptr+0`) and `consumed` (`i32` LE at `out_ptr+8`) and returning `status` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`).

- Export: `parse_u64_hex` with signature `(i32 buf, i32 len, i32 out_ptr) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` and `[out_ptr, out_ptr + 12)` within the 65536-byte linear memory page with `len <= 4096`. If out of range, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/parse_u64_hex@0.0.0`.
