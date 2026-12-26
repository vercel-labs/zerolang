# Calling Convention: wasm/flash_attn_f32@0.0.0 (wasm32-browser)

- Export: `flash_attn_f32(q_ptr: i32, k_ptr: i32, v_ptr: i32, mask_ptr: i32, out_ptr: i32, seq_len: i32, head_dim: i32, scale_bits: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `q` & `out` (`head_dim` `f32`), `k` & `v` (`seq_len*head_dim` `f32`), `mask` (`seq_len` `f32`, `-Inf` masks key), `seq_len, head_dim <= 128`, `seq_len*head_dim <= 4096`, `scale_bits` strictly positive finite `f32` bits; `out` disjoint from inputs
- Output: `0` on success (deterministic `0.0` on all-masked rows, zero `NaN`), `1` untouched on invalid args/span/overlap
