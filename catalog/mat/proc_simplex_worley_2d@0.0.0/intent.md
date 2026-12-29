# mat/proc_simplex_worley_2d@0.0.0

## x86_64

Evaluate 2D Simplex gradient noise (mode=0) or 2D Worley cellular Euclidean distance noise (mode=1 F1, mode=2 F2-F1) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] or -1 on invalid mode.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `x_q12`, `rsi` = `y_q12`, `rdx` = `mode`, `rcx` = `seed` -> `rax` = `noise_q12`).
- Bounds: Pure arithmetic (zero memory access); mode in [0..2].
- Code size: 856 bytes.

## arm64

Evaluate 2D Simplex gradient noise (mode=0) or 2D Worley cellular Euclidean distance noise (mode=1 F1, mode=2 F2-F1) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] or -1 on invalid mode.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `x_q12`, `x1` = `y_q12`, `x2` = `mode`, `x3` = `seed` -> `x0` = `noise_q12`).
- Bounds: Pure arithmetic (zero memory access); mode in [0..2].
- Code size: 764 bytes.
- Parity counterpart of `mat/proc_simplex_worley_2d@0.0.0`.

## wasm32

Evaluate 2D Simplex gradient noise (mode=0) or 2D Worley cellular Euclidean distance noise (mode=1 F1, mode=2 F2-F1) at Q12 coordinates (x_q12, y_q12) and 32-bit seed. Returns UNORM12 noise in [0..4096] or -1 on invalid mode.

- Export: `proc_simplex_worley_2d` with signature `(i32 x_q12, i32 y_q12, i32 mode, i32 seed) -> i32 noise_q12` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Pure arithmetic (zero memory access); mode in [0..2].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 957 bytes.
- Parity counterpart of `mat/proc_simplex_worley_2d@0.0.0`.
