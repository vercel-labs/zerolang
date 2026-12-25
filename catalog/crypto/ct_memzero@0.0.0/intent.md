# crypto/ct_memzero

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` with zero bytes.

- Signature: `(rdi = buf, rsi = len) -> rax = len`
- Constant-time model: `x86_64-doitm-v1` with Tier-2 secret memory erasure VC on `buf[0..len)`.
