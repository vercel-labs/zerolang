# pdf/skip_ws@0.0.0

## x86_64

Return the byte offset (`0..len`) of the first byte in `[buf, buf + len)` that is not an ISO 32000-1 §7.2.2 PDF white-space byte (`NUL`, `HT`, `LF`, `FF`, `CR`, `SP`), or `len` if all bytes are white-space.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`0..len`).
- Edge cases: empty->`0`; no leading ws->`0`; mixed NUL/FF/CRLF/SP before `"/Type"`->offset of `'/'`; all ws->`len`.

## arm64

Return the byte offset (`0..len`) of the first byte in `[buf, buf + len)` that is not an ISO 32000-1 §7.2.2 PDF white-space byte (`NUL`, `HT`, `LF`, `FF`, `CR`, `SP`), or `len` if all bytes are white-space.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`0..len`).
- Edge cases: empty->`0`; no leading ws->`0`; mixed NUL/FF/CRLF/SP before `"/Type"`->offset of `'/'`; all ws->`len`.

## wasm32

Return the byte offset (`0..len`) of the first non-PDF-whitespace byte in `[buf, buf + len)`, or `len` if all bytes are whitespace.

- ABI: `(buf: i32, len: i32) -> off: i32`.
