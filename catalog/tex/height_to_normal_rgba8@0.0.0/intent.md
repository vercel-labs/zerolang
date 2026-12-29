# tex/height_to_normal_rgba8@0.0.0

## x86_64

Convert a WxH 8-bit height/bump map into a tangent-space RGBA8 normal map (with original height preserved in Alpha) using edge-clamped central differences, strength_q8 scaling, and exact binary restoring isqrt normalization. Returns bytes written or -1.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `dst`, `rsi` = `dst_cap`, `rdx` = `src`, `rcx` = `src_len`, `r8` = `wh_packed`, `r9` = `strength_q8` -> `rax` = `bytes_written`).
- Bounds: dst_cap <= 4096, src_len <= 4096, W/H in [1..64], W*H <= min(1024, src_len), W*H*4 <= dst_cap, strength_q8 <= 4096.
- Code size: 725 bytes.

## arm64

Convert a WxH 8-bit height/bump map into a tangent-space RGBA8 normal map (with original height preserved in Alpha) using edge-clamped central differences, strength_q8 scaling, and exact binary restoring isqrt normalization. Returns bytes written or -1.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `dst`, `x1` = `dst_cap`, `x2` = `src`, `x3` = `src_len`, `x4` = `wh_packed`, `x5` = `strength_q8` -> `x0` = `bytes_written`).
- Bounds: dst_cap <= 4096, src_len <= 4096, W/H in [1..64], W*H <= min(1024, src_len), W*H*4 <= dst_cap, strength_q8 <= 4096.
- Code size: 576 bytes.
- Parity counterpart of `tex/height_to_normal_rgba8@0.0.0`.

## wasm32

Convert a WxH 8-bit height/bump map into a tangent-space RGBA8 normal map (with original height preserved in Alpha) using edge-clamped central differences, strength_q8 scaling, and exact binary restoring isqrt normalization. Returns bytes written or -1.

- Export: `height_to_normal_rgba8` with signature `(i32 dst, i32 dst_cap, i32 src, i32 src_len, i32 wh_packed, i32 strength_q8) -> i32 bytes_written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: dst_cap <= 4096, src_len <= 4096, W/H in [1..64], W*H <= min(1024, src_len), W*H*4 <= dst_cap, strength_q8 <= 4096.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 807 bytes.
- Parity counterpart of `tex/height_to_normal_rgba8@0.0.0`.
