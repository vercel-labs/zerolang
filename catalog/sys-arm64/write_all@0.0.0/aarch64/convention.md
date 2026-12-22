# Convention: sys-arm64/write_all@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = fd`, `x1 = buf`, `x2 = count`
- Return: `x0 = total bytes written` or negative Linux errno
- Clobbers: `x0`, `x1`, `x2`, `x8`, `x9`, `x10`, `flags`
- Stack: 0 bytes
