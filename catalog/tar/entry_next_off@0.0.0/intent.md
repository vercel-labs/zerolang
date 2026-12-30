# tar/entry_next_off@0.0.0

Return the byte offset from the start of a 512-byte POSIX tar header to the next 512-byte header for a payload of `size` (`u32`, `0..4294967295`) bytes: `512 + (((size + 511) >> 9) << 9)` (`512..4294967808`, no 32-bit wrap).

- ABI (x86_64): `rdi = size` (`u32`) -> `rax = next_off` (`u64`, `512..4294967808`).
- ABI (arm64): `x0 = size` (`u32`) -> `x0 = next_off` (`u64`, `512..4294967808`).
- ABI (wasm32): `(size: i32) -> i64` (`512..4294967808`).
