# vdb/nanovdb_grid_read@0.0.0

## x86_64

Validate a 672-byte NanoVDB GridData header (magic "NanoVDB0", major version 32, grid type 1..15, grid class 0..4, size bounds vs file_len) into out[0..27] (7x u32). Returns 672 on success, -2 on unsupported version/type/class, or -1 on bad magic/bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `file_len`, `rcx` = `out` -> `rax` = `grid_type`).
- Bounds: Bounded input len in [672, 4096]; out is 28 writable bytes disjoint from buf.
- Code size: 189 bytes.

## arm64

Validate a 672-byte NanoVDB GridData header (magic "NanoVDB0", major version 32, grid type 1..15, grid class 0..4, size bounds vs file_len) into out[0..27] (7x u32). Returns 672 on success, -2 on unsupported version/type/class, or -1 on bad magic/bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `file_len`, `x3` = `out` -> `x0` = `grid_type`).
- Bounds: Bounded input len in [672, 4096]; out is 28 writable bytes disjoint from buf.
- Code size: 212 bytes.
- Parity counterpart of `vdb/nanovdb_grid_read@0.0.0`.

## wasm32

Validate a 672-byte NanoVDB GridData header (magic "NanoVDB0", major version 32, grid type 1..15, grid class 0..4, size bounds vs file_len) into out[0..27] (7x u32). Returns 672 on success, -2 on unsupported version/type/class, or -1 on bad magic/bounds.

- Export: `nanovdb_grid_read` with signature `(i32 buf, i32 len, i32 file_len, i32 out) -> i32 grid_type` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [672, 4096]; out is 28 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 357 bytes.
- Parity counterpart of `vdb/nanovdb_grid_read@0.0.0`.
