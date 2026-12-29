# core/parse_u64_hex@0.0.0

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
