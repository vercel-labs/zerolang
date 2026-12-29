# wasmhdr-arm64/valtype_kind@0.0.0

Classify WebAssembly 2.0 binary value type byte.

Classifies a WebAssembly 2.0 §5.3.1 value type byte: `1`=i32 (`0x7f`), `2`=i64 (`0x7e`), `3`=f32 (`0x7d`), `4`=f64 (`0x7c`), `5`=v128 (`0x7b`), `6`=reftype (`0x70` funcref / `0x6f` externref), else `0`.
