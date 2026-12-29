# eth/is_vlan_tpid@0.0.0

## x86_64

Return `1` if `et` (`0..65535`) is an IEEE 802.1Q (`0x8100`) or IEEE 802.1ad (`0x88a8`) VLAN Tag Protocol Identifier, else `0`.

- ABI: `rdi = et` (`0..65535`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0x8100`, `0x88a8` -> `1`; `0x0800`, `0x86dd` -> `0`.

## arm64

Return `1` if `et` (`0..65535`) is an IEEE 802.1Q (`0x8100`) or IEEE 802.1ad (`0x88a8`) VLAN Tag Protocol Identifier, else `0`.

- ABI: `x0 = et` (`0..65535`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0x8100`, `0x88a8` -> `1`; `0x0800`, `0x86dd` -> `0`.
