# bson/capnp_ptr_kind@0.0.0

Extract 2-bit Cap'n Proto pointer kind tag.

Extracts the low 2 bits (`b0 & 3`) of a Cap'n Proto 64-bit pointer word: `0`=Struct, `1`=List, `2`=Far, `3`=Other/Capability.

## wasm32

Return `b0 & 3`.

- ABI: `(b0: i32) -> result: i32`.
