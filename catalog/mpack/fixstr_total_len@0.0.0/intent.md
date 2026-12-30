# mpack/fixstr_total_len@0.0.0

## x86_64

Return the total encoded byte length (`1..32`, header + payload) of a complete MessagePack `fixstr` (`0xa0..0xbf`) at `[buf, buf + len)`, or `0` if empty, not a `fixstr`, or truncated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total_len` (`0..32`).
- Edge cases: `""`->`0`; `a0` (empty str)->`1`; `a2 68 69 ff` (`"hi"` + trailing)->`3`; `a5 68 69` (truncated)->`0`; `c0` (nil)->`0`.

## arm64

Return the total encoded byte length (`1..32`, header + payload) of a complete MessagePack `fixstr` (`0xa0..0xbf`) at `[buf, buf + len)`, or `0` if empty, not a `fixstr`, or truncated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total_len` (`0..32`).
- Edge cases: `""`->`0`; `a0` (empty str)->`1`; `a2 68 69 ff` (`"hi"` + trailing)->`3`; `a5 68 69` (truncated)->`0`; `c0` (nil)->`0`.

## wasm32

Return total encoded byte length (`1..32`) of complete MessagePack fixstr at `buf[0..len-1]`, or `0`.

- ABI: `(buf: i32, len: i32) -> total_len: i32`.
