# quic/pkt_num_len@0.0.0

## x86_64

Extract the RFC 9000 §17.2 / §17.3 Packet Number Length (`1..4` bytes) from a QUIC packet header first byte `b0` (`0..255`), computed as `(b0 & 3) + 1`.

- ABI: `rdi = b0` (`0..255`) -> `rax = pn_len` (`1..4`).

## arm64

Extract the QUIC Packet Number Length `(b0 & 3) + 1` (`1..4`).

- ABI: `x0 = b0` (`0..255`) -> `x0 = pn_len` (`1..4`).

## wasm32

Extract the QUIC Packet Number Length `(b0 & 3) + 1` (`1..4`).
