# bgp-arm64/dhcp_has_cookie@0.0.0

Detect RFC 2131 DHCPv4 magic cookie at offset 236.

Checks whether `buf[0..len)` is at least 240 bytes and carries the RFC 2131 §3 DHCP magic cookie `63 82 53 63` at `buf[236..240]`.
