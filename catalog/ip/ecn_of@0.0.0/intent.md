# ip/ecn_of@0.0.0

Extracts the 2-bit RFC 3168 Explicit Congestion Notification (ECN) field (`tos & 3`, `0..3`: `0`=Not-ECT, `1`=ECT(1), `2`=ECT(0), `3`=CE) from an IPv4 TOS or IPv6 Traffic Class byte (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
