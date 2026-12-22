# Convention: sys-arm64/futex_wake@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = uaddr`, `x1 = count`
- Return: `x0 = woken` count or negative Linux errno
- Clobbers: `x0`, `x1`, `x2`, `x3`, `x4`, `x5`, `x8`, `flags`
- Stack: 0 bytes
