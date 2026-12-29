# mat/pbr_layer_blend@0.0.0

## x86_64

Blend two 8-field UNORM8 metallic-roughness + clearcoat PBR materials (base, top -> out, 32B each) using alpha in [0..255]: mode=0 linear mix, mode=1 energy-conserving clearcoat over-layer with squared-roughness isqrt blend and multiplicative AO. Returns 0 or -1.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `out`, `rsi` = `base`, `rdx` = `top`, `rcx` = `alpha`, `r8` = `mode` -> `rax` = `status`).
- Bounds: Fixed 32-byte material structs (out disjoint from base/top); rejects any field > 255, alpha > 255, or mode > 1.
- Code size: 453 bytes.

## arm64

Blend two 8-field UNORM8 metallic-roughness + clearcoat PBR materials (base, top -> out, 32B each) using alpha in [0..255]: mode=0 linear mix, mode=1 energy-conserving clearcoat over-layer with squared-roughness isqrt blend and multiplicative AO. Returns 0 or -1.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `out`, `x1` = `base`, `x2` = `top`, `x3` = `alpha`, `x4` = `mode` -> `x0` = `status`).
- Bounds: Fixed 32-byte material structs (out disjoint from base/top); rejects any field > 255, alpha > 255, or mode > 1.
- Code size: 456 bytes.
- Parity counterpart of `mat/pbr_layer_blend@0.0.0`.

## wasm32

Blend two 8-field UNORM8 metallic-roughness + clearcoat PBR materials (base, top -> out, 32B each) using alpha in [0..255]: mode=0 linear mix, mode=1 energy-conserving clearcoat over-layer with squared-roughness isqrt blend and multiplicative AO. Returns 0 or -1.

- Export: `pbr_layer_blend` with signature `(i32 out, i32 base, i32 top, i32 alpha, i32 mode) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Fixed 32-byte material structs (out disjoint from base/top); rejects any field > 255, alpha > 255, or mode > 1.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 839 bytes.
- Parity counterpart of `mat/pbr_layer_blend@0.0.0`.
