# Convention: sys-arm64/seccomp_install@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = fprog` (nullable pointer to 16-byte `sock_fprog`)
- Return: `x0 = status` (`0` or negative Linux errno)
- Clobbers: `x0`, `x1`, `x2`, `x3`, `x4`, `x8`, `x9`, `flags`
- Stack: 0 bytes
