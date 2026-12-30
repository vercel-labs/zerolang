# eth/frame_inner_ethertype_be@0.0.0

Extract the inner big-endian Ethernet II EtherType (`>= 0x0600`) from `[buf, buf + len)`, transparently skipping 0 or 1 outer IEEE 802.1Q (`0x8100`) / 802.1ad (`0x88a8`) VLAN tag, returning `-1` if truncated or non-Ethernet-II.
