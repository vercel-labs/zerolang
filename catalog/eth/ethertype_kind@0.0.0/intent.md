# eth/ethertype_kind@0.0.0

## x86_64

Classify common IEEE 802.3 EtherTypes (`0..65535`): `1`=IPv4 (`0x0800`), `2`=ARP (`0x0806`), `3`=802.1Q VLAN (`0x8100`), `4`=IPv6 (`0x86dd`), `5`=802.1ad QinQ (`0x88a8`), `6`=MPLS unicast (`0x8847`), else `0`.

- ABI: `rdi = et` (`0..65535`) -> `rax = kind` (`0..6`).
- Edge cases: all 6 standard EtherTypes -> `1..6`; unknown or 802.3 length (`1500`) -> `0`.

## arm64

Classify common IEEE 802.3 EtherTypes (`0..65535`): `1`=IPv4 (`0x0800`), `2`=ARP (`0x0806`), `3`=802.1Q VLAN (`0x8100`), `4`=IPv6 (`0x86dd`), `5`=802.1ad QinQ (`0x88a8`), `6`=MPLS unicast (`0x8847`), else `0`.

- ABI: `x0 = et` (`0..65535`) -> `x0 = kind` (`0..6`).
- Edge cases: all 6 standard EtherTypes -> `1..6`; unknown or 802.3 length (`1500`) -> `0`.
