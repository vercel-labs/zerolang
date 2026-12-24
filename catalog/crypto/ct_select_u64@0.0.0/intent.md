# crypto/ct_select_u64

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`).

- Signature: `(rdi = cond, rsi = a, rdx = b) -> rax = selected`
- Constant-time model: `x86_64-doitm-v1` (uses `neg`/`sbb` mask, zero branches, erases `rcx` and flags before `ret`).
