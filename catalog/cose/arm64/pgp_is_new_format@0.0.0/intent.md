# cose-arm64/pgp_is_new_format@0.0.0

Detect RFC 4880 OpenPGP new-format packet header byte.

Returns `1` iff `b0` is a valid RFC 4880 §4.2.2 new-format OpenPGP packet header byte (`b0 >= 0xc1`), else `0`.
