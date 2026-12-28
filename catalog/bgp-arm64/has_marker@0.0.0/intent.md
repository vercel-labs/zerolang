# bgp-arm64/has_marker@0.0.0

Detect RFC 4271 BGP-4 16-byte all-0xff marker.

Checks whether `buf[0..len)` is at least 19 bytes and all 16 bytes `buf[0..16]` equal `0xff` per RFC 4271 §4.1.
