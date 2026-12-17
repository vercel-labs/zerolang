# core/fmt_u64_hex@0.0.0

Formats an unsigned 64-bit integer as minimal lowercase ASCII hexadecimal into `dst`.

## Behavior

- Writes 1 to 16 lowercase ASCII hex digits (`'0'..'9'`, `'a'..'f'`) into `dst[0 .. written-1]`.
- No `"0x"` prefix, no NUL terminator, and no leading zeros (except `"0"` for `val == 0`).
- Returns `written` (`1..16`) in `rax`.
- Writes only `dst[0 .. written-1]`; bytes past `written` are untouched.
