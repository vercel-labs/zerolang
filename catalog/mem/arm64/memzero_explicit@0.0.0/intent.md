# mem-arm64/memzero_explicit

Explicitly zero every byte in writable `[dst, dst + len)` via a byte store loop and return `len` in `x0`.

- ABI: `x0 = dst` (writable span), `x1 = len` -> `x0 = len`.
