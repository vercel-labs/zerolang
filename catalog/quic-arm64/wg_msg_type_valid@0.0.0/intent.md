# quic-arm64/wg_msg_type_valid@0.0.0

Validate WireGuard UDP packet message type and reserved header bytes.

Checks whether `buf[0..len)` is at least 32 bytes, has WireGuard message type `buf[0]` in `1..4` (Initiation, Response, Cookie, Transport), and has zero reserved bytes `buf[1..4] == 00 00 00`.
