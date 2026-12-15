# core/parse_u64_dec@1.0.0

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
