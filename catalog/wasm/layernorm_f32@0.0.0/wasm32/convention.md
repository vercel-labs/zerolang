# Calling Convention: wasm/layernorm_f32@0.0.0 (wasm32-browser)

- Export: `layernorm_f32(src: i32, gamma: i32, beta: i32, dst: i32, n: i32, eps_bits: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `src`, `gamma`, `beta`, `dst` (`n` × `f32`), `n <= 8192`, `eps_bits` strictly positive finite `f32` bits; `dst == src` allowed, partial overlap with `src` or any overlap with `gamma`/`beta` refused
- Output: `0` on success, `1` untouched on invalid `eps`/span/overlap
