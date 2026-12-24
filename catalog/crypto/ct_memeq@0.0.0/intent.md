# crypto/ct_memeq

Constant-time equality check over two secret byte spans `[a, a + len)` and `[b, b + len)`.

- Signature: `(rdi = a, rsi = b, rdx = len) -> rax = 0 | 1`
- Constant-time model: `x86_64-doitm-v1` (zero secret-dependent branches or memory addresses; erases `r8`, `r9`, `r10`, and flags before `ret`).
