# cbor/is_canonical_head@0.0.0

## x86_64

Validate an RFC 8949 §4.2.1 Core Deterministic CBOR head at `buf[0..len-1]`: rejects empty/truncated heads, indefinite lengths (`ai=31`), reserved `ai=28..30`, non-minimal integer arguments, and ill-formed simple values (`f8 00..1f`). Returns `1` if canonical, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ok` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = ok`.

## wasm32

- ABI: `(buf: i32, len: i32) -> ok: i32`.
