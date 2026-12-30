# eth/arp_opcode_be@0.0.0

Parse the big-endian RFC 826 ARP operation code (`1` = Request, `2` = Reply) from a valid `>= 28`-byte Ethernet/IPv4 ARP packet (`htype == 1`, `ptype == 0x0800`, `hlen == 6`, `plen == 4`), returning `-1` if short or malformed.
