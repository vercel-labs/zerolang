# mat/proc_perlin_fbm_2d@0.0.0

## x86_64

Evaluate 2D Perlin quintic gradient noise with multi-octave fBm (lacunarity 2.0, persistence 0.5, octaves 1..8) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] (2048 = zero) or -1 on invalid octaves.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `x_q12`, `rsi` = `y_q12`, `rdx` = `octaves`, `rcx` = `seed` -> `rax` = `noise_q12`).
- Bounds: Pure arithmetic (zero memory access); octaves in [1..8].
- Code size: 634 bytes.

## arm64

Evaluate 2D Perlin quintic gradient noise with multi-octave fBm (lacunarity 2.0, persistence 0.5, octaves 1..8) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] (2048 = zero) or -1 on invalid octaves.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `x_q12`, `x1` = `y_q12`, `x2` = `octaves`, `x3` = `seed` -> `x0` = `noise_q12`).
- Bounds: Pure arithmetic (zero memory access); octaves in [1..8].
- Code size: 548 bytes.
- Parity counterpart of `mat/proc_perlin_fbm_2d@0.0.0`.

## wasm32

Evaluate 2D Perlin quintic gradient noise with multi-octave fBm (lacunarity 2.0, persistence 0.5, octaves 1..8) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] (2048 = zero) or -1 on invalid octaves.

- Export: `proc_perlin_fbm_2d` with signature `(i32 x_q12, i32 y_q12, i32 octaves, i32 seed) -> i32 noise_q12` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Pure arithmetic (zero memory access); octaves in [1..8].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 643 bytes.
- Parity counterpart of `mat/proc_perlin_fbm_2d@0.0.0`.
