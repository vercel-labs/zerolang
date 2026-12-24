# crypto/ct_is_zero

Constant-time check whether every byte in secret buffer `[buf, buf + len)` is zero.

- Signature: `(rdi = buf, rsi = len) -> rax = 0 | 1`
- Constant-time model: `x86_64-doitm-v1` (zero secret-dependent branches; erases `r8`, `r10`, and flags before `ret`).
