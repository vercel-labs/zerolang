# eth/vlan_pcp_of@0.0.0

## x86_64

Extract the 3-bit IEEE 802.1Q Priority Code Point (`(tci >> 13) & 7`, `0..7`) from a 16-bit Tag Control Information word.

- ABI: `rdi = tci` (`0..65535`) -> `rax = pcp` (`0..7`).
- Edge cases: `0x0fff`->`0`; `0x6064`->`3`; `0xa001`->`5`; `0xffff`->`7`.

## arm64

Extract the 3-bit IEEE 802.1Q Priority Code Point (`(tci >> 13) & 7`, `0..7`) from a 16-bit Tag Control Information word.

- ABI: `x0 = tci` (`0..65535`) -> `x0 = pcp` (`0..7`).
- Edge cases: `0x0fff`->`0`; `0x6064`->`3`; `0xa001`->`5`; `0xffff`->`7`.
