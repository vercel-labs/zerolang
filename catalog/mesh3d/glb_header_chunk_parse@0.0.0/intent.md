# mesh3d/glb_header_chunk_parse@0.0.0

## x86_64

Validate a glTF 2.0 GLB binary container header (magic "glTF", version 2, 4-byte aligned length) and JSON/BIN chunk framing, writing [total_len, json_off, json_len, bin_off, bin_len] to out[0..19]. Returns 1 (JSON only), 2 (JSON+BIN), or -1 on malformed input.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `out` -> `rax` = `chunk_count`).
- Bounds: Bounded input len in [20, 4096]; out is 20 writable bytes disjoint from buf.
- Code size: 259 bytes.

## arm64

Validate a glTF 2.0 GLB binary container header (magic "glTF", version 2, 4-byte aligned length) and JSON/BIN chunk framing, writing [total_len, json_off, json_len, bin_off, bin_len] to out[0..19]. Returns 1 (JSON only), 2 (JSON+BIN), or -1 on malformed input.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `out` -> `x0` = `chunk_count`).
- Bounds: Bounded input len in [20, 4096]; out is 20 writable bytes disjoint from buf.
- Code size: 280 bytes.
- Parity counterpart of `mesh3d/glb_header_chunk_parse@0.0.0`.

## wasm32

Validate a glTF 2.0 GLB binary container header (magic "glTF", version 2, 4-byte aligned length) and JSON/BIN chunk framing, writing [total_len, json_off, json_len, bin_off, bin_len] to out[0..19]. Returns 1 (JSON only), 2 (JSON+BIN), or -1 on malformed input.

- Export: `glb_header_chunk_parse` with signature `(i32 buf, i32 len, i32 out) -> i32 chunk_count` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [20, 4096]; out is 20 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 444 bytes.
- Parity counterpart of `mesh3d/glb_header_chunk_parse@0.0.0`.
