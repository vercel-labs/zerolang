# cose-arm64/pgp_is_pkt_hdr@0.0.0

Validate RFC 4880 OpenPGP packet header first byte.

Returns `1` iff `b0` has bit 7 set and a nonzero OpenPGP packet tag in either old (`0x84..0xbf`) or new (`0xc1..0xff`) format per RFC 4880 §4.2, else `0`.
