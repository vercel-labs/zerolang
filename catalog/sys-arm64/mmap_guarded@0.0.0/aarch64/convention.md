# Convention: sys-arm64/mmap_guarded@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = addr`, `x1 = length`, `x2 = prot`, `x3 = flags`, `x4 = fd`, `x5 = offset`
- Return: `x0 = mapped_addr` or negative Linux errno (`-22` on guard refusal)
- Clobbers: `x0`, `x8`, `flags`
- Stack: 0 bytes
