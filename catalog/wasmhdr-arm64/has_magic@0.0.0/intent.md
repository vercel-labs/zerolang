# wasmhdr-arm64/has_magic@0.0.0

Detect WebAssembly binary module 4-byte magic prefix.

Checks whether `buf[0..len)` is at least 8 bytes and begins with the WebAssembly 2.0 §5.5.16 binary magic `\0asm` (`00 61 73 6d`).
