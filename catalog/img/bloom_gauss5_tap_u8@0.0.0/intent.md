# img/bloom_gauss5_tap_u8@0.0.0

Evaluates a single 5-tap separable Gaussian blur kernel `[1, 4, 6, 4, 1] / 16`
with round-to-nearest (`+8 >> 4`) on five `u8` samples `p0..p4` in `0..255`.

Pass adjacent samples (`stride = 1`) for fine core bloom, or strided samples
(`stride = 2, 4, ...`) across horizontal and vertical passes for multi-scale
separable Gaussian bloom pyramids.

## Contract

- Inputs: `p0, p1, p2, p3, p4` (`u32`, each `<= 255`)
- Return: `out` (`u32`, `<= 255`) = `(p0 + 4*p1 + 6*p2 + 4*p3 + p4 + 8) >> 4`
- Pure leaf routine: no memory access, no stack usage, branchless.
