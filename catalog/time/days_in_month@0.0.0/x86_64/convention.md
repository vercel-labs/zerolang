# time/days_in_month x86-64 convention

- `rdi`: unsigned 32-bit proleptic Gregorian year (`0..4294967295`).
- `rsi`: unsigned 32-bit month (`1..12`, out-of-range returns `0`).
- Returns day count (`0` or `28..31`) zero-extended in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, rdx, r8, r9, r10, r11.
