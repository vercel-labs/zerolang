# eth/frame_header_len@0.0.0

Return the IEEE 802.3 Ethernet II header byte length (`14` untagged, `18` with a single 802.1Q `0x8100` or 802.1ad `0x88a8` VLAN tag) when `[buf, buf + len)` contains a complete header ending with an Ethernet II EtherType (`>= 0x0600`), else `-1`.
