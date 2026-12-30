# regex/cclass_compile@0.0.0

## x86_64

Compile a POSIX/RE2 ASCII character class `[...]` starting at `buf[0] == '['` into a 256-bit (32-byte, align 8) membership bitmap at `out_bitmap32`. Supports leading `^` negation, leading literal `]` / `^]`, byte ranges `a-z` (rejecting inverted ranges `lo > hi`), trailing/leading literal `-`, control escapes (`\n`, `\r`, `\t`, `\f`, `\v`), shorthand class escapes (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`), and literal `\x` escapes. Returns total bytes consumed (`close_off + 1`), or `-1` on invalid/unclosed class or inverted range.

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = out_bitmap32` (write, 32 bytes, align 8) -> `rax = consumed` (`-1` or `3..len`).

## arm64

Compile an ASCII character class `[...]` into a 256-bit (32-byte) bitmap at `out_bitmap32`.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = out_bitmap32` (write, 32 bytes, align 8) -> `x0 = consumed`.

## wasm32

Compile an ASCII character class `[...]` into a 256-bit (32-byte) bitmap at `out_bitmap32`.

- ABI: `(buf: i32, len: i32, out_bitmap32: i32) -> consumed: i32`.
