# time/day_of_year x86-64 convention

- `rdi`: unsigned 32-bit proleptic Gregorian year (`0..4294967295`).
- `rsi`: unsigned 32-bit month (`1..12`).
- `rdx`: unsigned 32-bit day of month (`1..days_in_month(year, month)`).
- Returns 1-based ordinal day (`1..366`), or `0` on invalid date, zero-extended in `rax`.
- Clobbers: rax, rcx, rsi, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rdx, r9, r10, r11.
