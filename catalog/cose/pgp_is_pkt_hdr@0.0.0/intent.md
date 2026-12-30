# cose/pgp_is_pkt_hdr@0.0.0

Validate RFC 4880 OpenPGP packet header first byte.

Returns `1` iff `b0` has bit 7 set and a nonzero OpenPGP packet tag in either old (`0x84..0xbf`) or new (`0xc1..0xff`) format per RFC 4880 §4.2, else `0`.

## wasm32

Return `1` if `b0 >= 0x84 && b0 != 0xc0`, else `0`.

- ABI: `(b0: i32) -> result: i32`.
