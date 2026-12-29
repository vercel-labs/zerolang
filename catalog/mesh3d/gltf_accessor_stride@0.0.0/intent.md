# mesh3d/gltf_accessor_stride@0.0.0

## x86_64

Validate glTF 2.0 accessor componentType, type code, element count, byteOffset, byteStride, and bufferView length. Returns effective stride on valid layout or -1 on invalid type, alignment, or bounds overflow.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `component_type`, `rsi` = `type_code`, `rdx` = `count`, `rcx` = `byte_offset`, `r8` = `byte_stride`, `r9` = `view_len` -> `rax` = `effective_stride`).
- Bounds: Pure arithmetic validation: count <= 65536, byteOffset <= 1048576, byteStride <= 252, viewLen <= 16777216.
- Code size: 239 bytes.

## arm64

Validate glTF 2.0 accessor componentType, type code, element count, byteOffset, byteStride, and bufferView length. Returns effective stride on valid layout or -1 on invalid type, alignment, or bounds overflow.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `component_type`, `x1` = `type_code`, `x2` = `count`, `x3` = `byte_offset`, `x4` = `byte_stride`, `x5` = `view_len` -> `x0` = `effective_stride`).
- Bounds: Pure arithmetic validation: count <= 65536, byteOffset <= 1048576, byteStride <= 252, viewLen <= 16777216.
- Code size: 280 bytes.
- Parity counterpart of `mesh3d/gltf_accessor_stride@0.0.0`.

## wasm32

Validate glTF 2.0 accessor componentType, type code, element count, byteOffset, byteStride, and bufferView length. Returns effective stride on valid layout or -1 on invalid type, alignment, or bounds overflow.

- Export: `gltf_accessor_stride` with signature `(i32 component_type, i32 type_code, i32 count, i32 byte_offset, i32 byte_stride, i32 view_len) -> i32 effective_stride` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Pure arithmetic validation: count <= 65536, byteOffset <= 1048576, byteStride <= 252, viewLen <= 16777216.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 352 bytes.
- Parity counterpart of `mesh3d/gltf_accessor_stride@0.0.0`.
