# wasm/dot_q4_k_q8_k@0.0.0

## Purpose

Compute the exact pure-integer Fixed SIMD128 `Q4_K × Q8_K` 256-element super-block weighted dot
products (`sum_{j=0..7} (sc[j] & 0x3f) * dot(q4_sub[j], q8_sub[j])`) for `Q4_K_M` LLM inference in
WebAssembly, writing one exact `i32` weighted sum per super-block into `out_ptr`.

## Behavior

On each call `dot_superblock_q4_k_q8_k(qs_ptr, q8_ptr, sc_ptr, out_ptr, nsb)`:

1. If `nsb == 0`, returns `0` without writing memory.
2. Validates `nsb <= 128`, full 64 KiB byte spans (`nsb*128` for `qs`, `nsb*256` for `q8`, `nsb*8`
   for `sc`, `nsb*4` for `out`), and non-overlap between `out` and all three inputs; returns `1`
   before any write on violation.
3. For each super-block and each of the 4 × 64-element chunks (32 packed `Q4_K` bytes: low nibbles
   for sub-block `2c`, high nibbles for sub-block `2c+1`), computes exact 32-element signed dot
   products via `i16x8.extend_{low,high}_i8x16_{u,s}` + `i32x4.dot_i16x8_s`, multiplies by the
   6-bit sub-block scale `sc & 0x3f`, and stores the exact `i32` sum (max magnitude `30,965,760`,
   zero overflow) at `out_ptr + sb*4`.
4. Returns `0`.
