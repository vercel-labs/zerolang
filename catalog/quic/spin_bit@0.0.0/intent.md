# quic/spin_bit@0.0.0

## x86_64

Extract the RFC 9000 §17.3.1 Short Header Latency Spin Bit (`(b0 >> 5) & 1`, `0 | 1`) from a QUIC 1-RTT packet first byte `b0` (`0..255`).

- ABI: `rdi = b0` (`0..255`) -> `rax = spin` (`0 | 1`).

## arm64

Extract the QUIC Short Header Spin Bit `(b0 >> 5) & 1`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = spin` (`0 | 1`).

## wasm32

Extract the QUIC Short Header Spin Bit `(b0 >> 5) & 1`.
