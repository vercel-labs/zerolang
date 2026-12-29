# audio/fft_butterfly_f32@0.0.0 calling convention (x86_64)

- `rdi`: `a` (`readwrite` pointer to `pairs * 8` bytes of interleaved `(re, im)` `f32` pairs, 4-byte aligned)
- `rsi`: `b` (`readwrite` pointer to `pairs * 8` bytes, disjoint from `a` and `tw`, 4-byte aligned)
- `rdx`: `tw` (`read` pointer to `pairs * 8` bytes of `(wr, wi)` `f32` twiddles, 4-byte aligned)
- `rcx`: `pairs` (`u64` pair count)
- Returns `rax = rdi`. Clobbers `rax, r8, xmm0..xmm7, flags`. Stack: `0` bytes.
