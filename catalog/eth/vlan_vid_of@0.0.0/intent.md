# eth/vlan_vid_of@0.0.0

## x86_64

Extract the 12-bit IEEE 802.1Q VLAN Identifier (`tci & 0x0fff`, `0..4095`) from a 16-bit Tag Control Information word.

- ABI: `rdi = tci` (`0..65535`) -> `rax = vid` (`0..4095`).
- Edge cases: `0x0000`->`0`; `0xe064` (PCP=7, VID=100)->`100`; `0xffff`->`4095`.

## arm64

Extract the 12-bit IEEE 802.1Q VLAN Identifier (`tci & 0x0fff`, `0..4095`) from a 16-bit Tag Control Information word.

- ABI: `x0 = tci` (`0..65535`) -> `x0 = vid` (`0..4095`).
- Edge cases: `0x0000`->`0`; `0xe064` (PCP=7, VID=100)->`100`; `0xffff`->`4095`.
