# audio-arm64/soft_clip_cubic_f32@0.0.0 calling convention (aarch64)

- `x0`: `buf` (`readwrite` pointer to `count * 4` bytes of `f32` samples, 4-byte aligned)
- `x1`: `count` (`u64` sample count)
- Returns `x0 = buf`. Clobbers `x2, x3, v0..v4, flags`. Stack: `0` bytes.
