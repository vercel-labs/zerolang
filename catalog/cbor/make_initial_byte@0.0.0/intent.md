# cbor/make_initial_byte@0.0.0

## x86_64

Compose RFC 8949 §3 CBOR initial byte `(mt << 5) | ai` (`0..255`).

- ABI: `rdi = mt` (`0..7`), `rsi = ai` (`0..31`) -> `rax = ib` (`0..255`).

## arm64

- ABI: `x0 = mt`, `x1 = ai` -> `x0 = ib`.

## wasm32

- ABI: `(mt: i32, ai: i32) -> ib: i32`.
