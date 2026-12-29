# vdb/openvdb_header_parse@0.0.0

## x86_64

Validate an OpenVDB file header (magic "\x20BOV\0\0\0\0", file version 220..224, library version, compression flags, grid count) into out[0..19] (5x u32). Returns header bytes (41) on success, -2 on unsupported file version or compression flags, or -1 on invalid magic/truncation.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `out` -> `rax` = `header_bytes`).
- Bounds: Bounded input len in [41, 4096]; out is 20 writable bytes disjoint from buf.
- Code size: 117 bytes.

## arm64

Validate an OpenVDB file header (magic "\x20BOV\0\0\0\0", file version 220..224, library version, compression flags, grid count) into out[0..19] (5x u32). Returns header bytes (41) on success, -2 on unsupported file version or compression flags, or -1 on invalid magic/truncation.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `out` -> `x0` = `header_bytes`).
- Bounds: Bounded input len in [41, 4096]; out is 20 writable bytes disjoint from buf.
- Code size: 140 bytes.
- Parity counterpart of `vdb/openvdb_header_parse@0.0.0`.

## wasm32

Validate an OpenVDB file header (magic "\x20BOV\0\0\0\0", file version 220..224, library version, compression flags, grid count) into out[0..19] (5x u32). Returns header bytes (41) on success, -2 on unsupported file version or compression flags, or -1 on invalid magic/truncation.

- Export: `openvdb_header_parse` with signature `(i32 buf, i32 len, i32 out) -> i32 header_bytes` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [41, 4096]; out is 20 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 264 bytes.
- Parity counterpart of `vdb/openvdb_header_parse@0.0.0`.
