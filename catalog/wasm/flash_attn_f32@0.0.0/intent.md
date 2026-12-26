# wasm/flash_attn_f32@0.0.0

## Purpose

Compute streaming single-query online-softmax scaled dot-product attention
`out[d] = sum_t softmax_t(dot(q, k[t]) * scale + mask[t]) * v[t, d]` using Fixed SIMD128 and an
inlined constrained Remez degree-4 minimax `exp2`, with explicit `-Inf` mask skipping so both
all-masked rows and all-masked-prefix → valid-key transitions never produce `NaN`.

## Behavior

On each call `flash_attn_f32(q_ptr, k_ptr, v_ptr, mask_ptr, out_ptr, seq_len, head_dim, scale_bits)`:

1. If `head_dim == 0`, returns `0` without writing memory.
2. Validates `seq_len <= 128`, `head_dim <= 128`, `seq_len * head_dim <= 4096`, strictly positive
   finite `scale_bits`, full 64 KiB byte spans, and non-overlap between `out` and all four input
   buffers; returns `1` before any write on violation.
3. Zero-initializes `out[0..head_dim-1]`. Streams `t = 0 .. seq_len - 1`, skipping any key with
   `mask[t] == -Inf`. Initializes `(m, l) = (score, 1.0)` on the first valid key (`l == 0.0`) and
   performs online softmax rescaling thereafter, finally dividing by `l` if `l > 0.0`.
4. Returns `0` (all-masked rows deterministically output `0.0`, zero `NaN`).
