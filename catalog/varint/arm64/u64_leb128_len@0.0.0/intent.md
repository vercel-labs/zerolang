# varint-arm64/u64_leb128_len@0.0.0

Compute exact unsigned LEB128 byte length of a 64-bit integer.

Returns the exact byte length (`1..10`) required to encode unsigned 64-bit integer `v` in unsigned LEB128 (Wasm / DWARF / Protobuf).
