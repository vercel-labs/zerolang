# eth/vlan_dei_of@0.0.0

Extract the 1-bit IEEE 802.1Q Drop Eligible Indicator (`(tci >> 12) & 1`, `0 | 1`) from a 16-bit Tag Control Information word (`0..65535`).
