# audio/fm_op_step@0.0.0 calling convention (x86_64)

- `rdi`: `dst` (`write` pointer to `count * 4` bytes of output `f32` samples, 4-byte aligned)
- `rsi`: `mod_in` (`read` pointer to `count * 4` bytes of modulation `f32` samples, 4-byte aligned)
- `rdx`: `state` (`readwrite` pointer to 16-byte state `{ u32 phase, u32 phase_inc, f32 mod_scale, f32 gain }`, 4-byte aligned)
- `rcx`: `count` (`u64` sample count)
- Returns `rax = rdi`. Clobbers `rax, r8, r9, r10, r11, xmm0..xmm8, flags`. Stack: `0` bytes.
