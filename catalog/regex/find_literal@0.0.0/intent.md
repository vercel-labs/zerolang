# regex/find_literal@0.0.0

## x86_64

Find the first byte offset (`0 .. hay_len - needle_len`) of literal `[needle, needle + needle_len)` inside `[hay, hay + hay_len)`. Returns `0` when `needle_len == 0`, or `-1` when `needle_len > hay_len` or not found.

- ABI: `rdi = hay` (read, span `rsi`), `rsi = hay_len`, `rdx = needle` (read, span `rcx`), `rcx = needle_len` -> `rax = offset` (`-1` or `0..hay_len`).

## arm64

Find the first byte offset of `needle` inside `hay`, or `-1` if not found (`0` if `needle_len == 0`).

- ABI: `x0 = hay` (read, span `x1`), `x1 = hay_len`, `x2 = needle` (read, span `x3`), `x3 = needle_len` -> `x0 = offset`.

## wasm32

Find the first byte offset of `needle` inside `hay`, or `-1` if not found (`0` if `needle_len == 0`).

- ABI: `(hay: i32, hay_len: i32, needle: i32, needle_len: i32) -> offset: i32`.
