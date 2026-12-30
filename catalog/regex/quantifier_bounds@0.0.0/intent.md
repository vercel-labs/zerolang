# regex/quantifier_bounds@0.0.0

## x86_64

Parse a leading regex quantifier (`*`, `+`, `?`, `{m}`, `{m,}`, or `{m,n}`, plus optional lazy `?` or possessive `+` modifier) starting at `buf[0]`, writing three little-endian `u32` words to `out_bounds` (`[min_rep, max_rep (0xFFFFFFFF for unbounded), flags (0=greedy, 1=lazy, 2=possessive)]`). Returns consumed bytes (`1..len`), or `-1` on invalid syntax, repeat count `> 65535`, or `min_rep > max_rep` (leaving `out_bounds` untouched on failure).

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = out_bounds` (write, 12 bytes) -> `rax = consumed` (`-1` or `1..len`).

## arm64

Parse a leading regex quantifier and write `[min_rep, max_rep, flags]` (`3 × u32` LE) to `out_bounds`.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = out_bounds` (write, 12 bytes) -> `x0 = consumed` (`-1` or `1..len`).

## wasm32

Parse a leading regex quantifier and write `[min_rep, max_rep, flags]` (`3 × u32` LE) to `out_bounds`.

- ABI: `(buf: i32, len: i32, out_bounds: i32) -> consumed: i32` (`-1` or `1..len`).
