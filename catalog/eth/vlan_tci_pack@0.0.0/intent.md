# eth/vlan_tci_pack@0.0.0

Pack IEEE 802.1Q Tag Control Information fields `(pcp: 0..7, dei: 0..1, vid: 0..4095)` into a 16-bit TCI `(pcp << 13) | (dei << 12) | vid`, returning `-1` if any field is out of range.
