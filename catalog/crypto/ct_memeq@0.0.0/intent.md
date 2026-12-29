# crypto/ct_memeq@0.0.0

## x86_64

Constant-time equality check over two secret byte spans `[a, a + len)` and `[b, b + len)`.

- Signature: `(rdi = a, rsi = b, rdx = len) -> rax = 0 | 1`
- Constant-time model: `x86_64-doitm-v1` (zero secret-dependent branches or memory addresses; erases `r8`, `r9`, `r10`, and flags before `ret`).

## arm64

## Behavior

Branchless constant-time equality check over two secret byte spans `[a, a + len)` (`x0`) and `[b, b + len)` (`x1`) of length `len` (`x2`), returning `1` if equal or `0` otherwise while erasing secret scratch registers and flags before `ret`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b`, `x2 = len` -> `x0 = 0 | 1`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 76 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_memeq@0.0.0`.
