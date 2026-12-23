# Convention: sys-arm64/mprotect_guarded@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = addr`, `x1 = length`, `x2 = prot`
- Return: `x0 = status` (`0` or negative Linux errno)
- Clobbers: `x0`, `x8`, `x9`, `flags`
- Stack: 0 bytes
