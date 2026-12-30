# h2/hpack_prefix_kind@0.0.0

## x86_64

Classify the first byte `b` (`0..255`) of an RFC 7541 §6 HPACK header field representation:
- `1`: Indexed Header Field (`1xxxxxxx`, §6.1)
- `2`: Literal Header Field with Incremental Indexing (`01xxxxxx`, §6.2.1)
- `3`: Dynamic Table Size Update (`001xxxxx`, §6.3)
- `4`: Literal Header Field Never Indexed (`0001xxxx`, §6.2.3)
- `0`: Literal Header Field Without Indexing (`0000xxxx`, §6.2.2)

- ABI: `rdi = b` (`0..255`) -> `rax = kind` (`0..4`).

## arm64

Classify RFC 7541 §6 HPACK header representation prefix byte `b` (`0..255`) -> `0..4`.

- ABI: `x0 = b` (`0..255`) -> `x0 = kind` (`0..4`).

## wasm32

Classify RFC 7541 §6 HPACK header representation prefix byte `b` (`i32`) -> `0..4`.
