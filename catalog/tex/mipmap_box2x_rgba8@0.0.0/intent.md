# tex/mipmap_box2x_rgba8@0.0.0

## x86_64

Generate one 2x box-filtered RGBA8 mipmap level from a src_w x src_h RGBA8 image using SWAR (c0+c1+c2+c3+2)>>2 per channel, supporting non-power-of-two odd dimensions via edge clamping. Returns bytes written or -1 on invalid bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `dst`, `rsi` = `dst_cap`, `rdx` = `src`, `rcx` = `src_len`, `r8` = `src_w`, `r9` = `src_h` -> `rax` = `bytes_written`).
- Bounds: dst_cap <= 4096, src_len <= 4096, src_w/src_h in [1..64], src_w*src_h*4 <= src_len, dst_w*dst_h*4 <= dst_cap.
- Code size: 641 bytes.

## arm64

Generate one 2x box-filtered RGBA8 mipmap level from a src_w x src_h RGBA8 image using SWAR (c0+c1+c2+c3+2)>>2 per channel, supporting non-power-of-two odd dimensions via edge clamping. Returns bytes written or -1 on invalid bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `dst`, `x1` = `dst_cap`, `x2` = `src`, `x3` = `src_len`, `x4` = `src_w`, `x5` = `src_h` -> `x0` = `bytes_written`).
- Bounds: dst_cap <= 4096, src_len <= 4096, src_w/src_h in [1..64], src_w*src_h*4 <= src_len, dst_w*dst_h*4 <= dst_cap.
- Code size: 524 bytes.
- Parity counterpart of `tex/mipmap_box2x_rgba8@0.0.0`.

## wasm32

Generate one 2x box-filtered RGBA8 mipmap level from a src_w x src_h RGBA8 image using SWAR (c0+c1+c2+c3+2)>>2 per channel, supporting non-power-of-two odd dimensions via edge clamping. Returns bytes written or -1 on invalid bounds.

- Export: `mipmap_box2x_rgba8` with signature `(i32 dst, i32 dst_cap, i32 src, i32 src_len, i32 src_w, i32 src_h) -> i32 bytes_written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: dst_cap <= 4096, src_len <= 4096, src_w/src_h in [1..64], src_w*src_h*4 <= src_len, dst_w*dst_h*4 <= dst_cap.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 696 bytes.
- Parity counterpart of `tex/mipmap_box2x_rgba8@0.0.0`.
