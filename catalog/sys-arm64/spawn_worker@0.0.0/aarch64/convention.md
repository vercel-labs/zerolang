# Convention: sys-arm64/spawn_worker@0.0.0

- Target: `linux-aarch64` (AAPCS64)
- Inputs: `x0 = worker`, `x1 = arg`, `x2 = stack_bytes`
- Return: `x0 = tid` (parent) or negative Linux errno
- Clobbers: `x0`, `x1`, `x2`, `x3`, `x4`, `x5`, `x8`, `x9`, `x10`, `flags`
- Stack: 32 bytes (16-byte aligned)
