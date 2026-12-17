# core/fmt_i64_dec@0.0.0

Formats a two's-complement signed 64-bit integer as minimal ASCII decimal into `dst`.

## Behavior

- For negative values, emits leading `'-'` followed by the unsigned magnitude digits (handling `INT64_MIN = -9223372036854775808` cleanly via two's-complement `neg` into unsigned magnitude `0x8000000000000000`).
- Writes 1 to 21 ASCII bytes into `dst[0 .. written-1]`, with no NUL terminator and no leading zeros.
- Returns `written` (`1..21`) in `rax`.
- Uses the exact shift-add `divu10` recurrence (no `div`/`mul`) and in-place digit reversal with zero stack bytes.
- `contract.json` sets `val.min = -9007199254740991` and `val.max = "profile.max_tracked"` due to the v1 JSON safe-integer schema limit; runtime handles the full signed 64-bit range `[-2^63, 2^63 - 1]`.
