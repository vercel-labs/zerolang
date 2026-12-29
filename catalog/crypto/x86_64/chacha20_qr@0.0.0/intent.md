# crypto/chacha20_qr

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)`.

- Signature: `(rdi = state) -> rax = 0`
- Constant-time model: `x86_64-doitm-v1` (erases secret registers `rcx`, `rdx`, `r8` and all status flags before `ret`).
