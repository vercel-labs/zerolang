# mesh3d/gltf_accessor_unpack@0.0.0

Strict glTF 2.0 (§3.6.2) binary bufferView/accessor de-interleaver and component unpacker supporting all 6 glTF component types (`5120=BYTE`, `5121=UNSIGNED_BYTE`, `5122=SHORT`, `5123=UNSIGNED_SHORT`, `5125=UNSIGNED_INT`, `5126=FLOAT`), all element arities (`SCALAR(1)`, `VEC2(2)`, `VEC3(3)`, `VEC4/MAT2(4)`, `MAT3(9)`, `MAT4(16)`), arbitrary `byte_offset`, and tightly-packed (`byte_stride = 0`) or interleaved (`byte_stride >= elem_bytes`) strides with full-width overflow-free bounds validation.

## Signature
`(buf: ptr<u8>, buf_len: u64, desc: ptr<u8>, out_i32: ptr<u8>) -> i64`
- `buf` (`read`, `align: 1`, `buf_len`, `0..4096` bytes): glTF 2.0 binary buffer slice.
- `buf_len`: `0..4096`.
- `desc` (`read`, `align: 4`, `32` bytes = `8 × u32 LE`): `[0]=component_type`, `[1]=num_comps` (`1|2|3|4|9|16`), `[2]=count` (`0..256`), `[3]=byte_offset`, `[4]=byte_stride`.
- `out_i32` (`write`, `align: 4`, `1024` bytes): up to `256` unpacked 32-bit values (`i8`/`i16` sign-extended to `i32`, `u8`/`u16` zero-extended to `u32`, `u32`/`f32` preserved bit-exact).
- Returns total unpacked scalars (`count * num_comps`) on success, or `-1` on invalid descriptor or out-of-bounds buffer span.
