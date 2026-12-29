# ip-arm64/dscp_of@0.0.0

Extract 6-bit RFC 2474 DSCP value from TOS / Traffic Class byte.

Extracts the 6-bit Differentiated Services Code Point `(tos >> 2) & 0x3f` (`0..63`) from an IPv4 TOS or IPv6 Traffic Class byte.
