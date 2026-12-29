# mesh3d/obj_face_triplet_parse@0.0.0

## x86_64

Parse one Wavefront OBJ face vertex index triplet ("v", "v/vt", "v//vn", or "v/vt/vn" with signed 1-based relative/absolute indices) into out[0..11] (3x i32, 0 if omitted). Returns bytes consumed on success or -1 on syntax/range error.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `out` -> `rax` = `bytes_consumed`).
- Bounds: Bounded input len in [1, 4096]; rejects zero index, magnitude > 100000000, or > 2 slashes.
- Code size: 306 bytes.

## arm64

Parse one Wavefront OBJ face vertex index triplet ("v", "v/vt", "v//vn", or "v/vt/vn" with signed 1-based relative/absolute indices) into out[0..11] (3x i32, 0 if omitted). Returns bytes consumed on success or -1 on syntax/range error.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `out` -> `x0` = `bytes_consumed`).
- Bounds: Bounded input len in [1, 4096]; rejects zero index, magnitude > 100000000, or > 2 slashes.
- Code size: 296 bytes.
- Parity counterpart of `mesh3d/obj_face_triplet_parse@0.0.0`.

## wasm32

Parse one Wavefront OBJ face vertex index triplet ("v", "v/vt", "v//vn", or "v/vt/vn" with signed 1-based relative/absolute indices) into out[0..11] (3x i32, 0 if omitted). Returns bytes consumed on success or -1 on syntax/range error.

- Export: `obj_face_triplet_parse` with signature `(i32 buf, i32 len, i32 out) -> i32 bytes_consumed` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [1, 4096]; rejects zero index, magnitude > 100000000, or > 2 slashes.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 478 bytes.
- Parity counterpart of `mesh3d/obj_face_triplet_parse@0.0.0`.
