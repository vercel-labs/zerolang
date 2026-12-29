# time/days_from_civil x86-64 convention

- `rdi`: unsigned 32-bit proleptic Gregorian year (`0..3999999`).
- `rsi`: unsigned 32-bit month (`1..12`).
- `rdx`: unsigned 32-bit day (`1..31`).
- Returns signed 64-bit days since `1970-01-01` in `rax`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, rdx, r10, r11.
