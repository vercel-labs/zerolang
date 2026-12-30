# rtp/payload_type_of@0.0.0

Extract 7-bit RFC 3550 RTP payload type from second byte.

Extracts the 7-bit RTP payload type `b1 & 0x7f` (`0..127`), masking off the Marker bit.

## wasm32

Extract 7-bit RTP payload type `b1 & 0x7f`.

- ABI: `(b1: i32) -> result: i32`.
