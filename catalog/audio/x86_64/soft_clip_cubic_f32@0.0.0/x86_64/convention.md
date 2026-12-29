# audio/soft_clip_cubic_f32@0.0.0 calling convention (x86_64)

- `rdi`: `buf` (`readwrite` pointer to `count * 4` bytes of `f32` samples, 4-byte aligned)
- `rsi`: `count` (`u64` sample count)
- Returns `rax = rdi`. Clobbers `rax, rcx, rdx, xmm0..xmm4, flags`. Stack: `0` bytes.
