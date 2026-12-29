# ip-arm64/v6_payload_len_be@0.0.0

Decode RFC 8200 IPv6 big-endian u16 Payload Length.

Decodes the big-endian u16 Payload Length at `buf[4..6]` when `len >= 40` and IP version == 6, returning `0` on short buffers or non-IPv6 headers.
