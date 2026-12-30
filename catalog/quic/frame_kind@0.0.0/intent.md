# quic/frame_kind@0.0.0

## x86_64

Classify an RFC 9000 §12.4 QUIC transport frame type `ftype` (`u32`):
- `1`: PADDING (`0x00`)
- `2`: PING (`0x01`)
- `3`: ACK (`0x02..0x03`)
- `4`: RESET_STREAM / STOP_SENDING (`0x04..0x05`)
- `5`: CRYPTO (`0x06`)
- `6`: NEW_TOKEN (`0x07`)
- `7`: STREAM (`0x08..0x0f`)
- `8`: Flow control (`0x10..0x17`: MAX_DATA..STREAMS_BLOCKED)
- `9`: Connection ID / Path (`0x18..0x1b`: NEW_CONNECTION_ID..PATH_RESPONSE)
- `10`: CONNECTION_CLOSE / HANDSHAKE_DONE (`0x1c..0x1e`)
- `0`: unknown / extension (`>= 0x1f`)

- ABI: `rdi = ftype` (`0..4294967295`) -> `rax = kind` (`0..10`).

## arm64

Classify an RFC 9000 §12.4 QUIC transport frame type `ftype` -> `0..10`.

- ABI: `x0 = ftype` (`0..4294967295`) -> `x0 = kind` (`0..10`).

## wasm32

Classify an RFC 9000 §12.4 QUIC transport frame type `ftype` -> `0..10`.
