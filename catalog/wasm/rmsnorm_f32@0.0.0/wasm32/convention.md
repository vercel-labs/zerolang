# Calling Convention: wasm/rmsnorm_f32@0.0.0 (wasm32-browser)

- Export: `rmsnorm_f32(src: i32, w: i32, dst: i32, n: i32, eps_bits: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `src`, `w`, `dst` (`n` × `f32`), `n <= 8192`, `eps_bits` (raw IEEE-754 `f32` bits, strictly positive finite); `dst == src` allowed, overlap with `w` or partial overlap with `src` refused
- Output: `0` on success, `1` with memory untouched on invalid `eps`/span/overlap
