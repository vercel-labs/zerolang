# Convention: sys-arm64/futex_wait@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = uaddr`, `x1 = expected`
- Return: `x0 = status` (`0` or negative Linux errno)
- Clobbers: `x0`, `x1`, `x2`, `x3`, `x4`, `x5`, `x8`, `flags`
- Stack: 0 bytes
