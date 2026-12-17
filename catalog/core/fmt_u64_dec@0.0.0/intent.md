# core/fmt_u64_dec@0.0.0

Formats an unsigned 64-bit integer as minimal ASCII decimal into `dst`.

## Behavior

- Writes 1 to 20 ASCII decimal digits (`'0'..'9'`) into `dst[0 .. written-1]`.
- No NUL terminator, no sign, and no leading zeros (except `"0"` for `val == 0`).
- Returns `written` (`1..20`) in `rax`.
- Uses an exact shift-add division-by-10 recurrence (`divu10`, zero `div`/`mul` opcodes) so every instruction stays inside the `zerolang-leaf-v1` ISA allowlist.
- Reverses generated digits in place inside `dst[0 .. written-1]`; zero stack bytes used.
