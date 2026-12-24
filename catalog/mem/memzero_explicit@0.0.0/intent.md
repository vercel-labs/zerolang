# mem/memzero_explicit

Explicitly zero every byte in writable `[dst, dst + len)` via a byte store loop and return `len` in `rax`.

- ABI: `rdi = dst` (writable span), `rsi = len` -> `rax = len`.
