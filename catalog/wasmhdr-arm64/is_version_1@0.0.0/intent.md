# wasmhdr-arm64/is_version_1@0.0.0

Detect valid WebAssembly binary version 1 module header.

Checks whether `buf[0..len)` is at least 8 bytes and matches the WebAssembly 2.0 §5.5.16 binary v1 header `\0asm\x01\0\0\0`.
