# audio-arm64/fm_op_step@0.0.0 calling convention (aarch64)

- `x0`: `dst` (`write` pointer to `count * 4` bytes of output `f32` samples, 4-byte aligned)
- `x1`: `mod_in` (`read` pointer to `count * 4` bytes of modulation `f32` samples, 4-byte aligned)
- `x2`: `state` (`readwrite` pointer to 16-byte state `{ u32 phase, u32 phase_inc, f32 mod_scale, f32 gain }`, 4-byte aligned)
- `x3`: `count` (`u64` sample count)
- Returns `x0 = dst`. Clobbers `x4, x5, x6, x7, v0..v6, flags`. Stack: `0` bytes.
