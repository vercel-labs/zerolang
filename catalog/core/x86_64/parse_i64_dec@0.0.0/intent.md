# core/parse_i64_dec@0.0.0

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
