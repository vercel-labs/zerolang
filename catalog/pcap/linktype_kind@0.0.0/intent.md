# pcap/linktype_kind@0.0.0

## x86_64

Classify common PCAP LINKTYPE/DLT values (`0..65535`): `1`=NULL/Loopback (`0`), `2`=Ethernet (`1`), `3`=Raw IP (`101`), `4`=IEEE 802.11 (`105`), `5`=Linux SLL (`113`), `6`=Linux SLL2 (`276`), else `0`.

- ABI: `rdi = lt` (`u16`) -> `rax = kind` (`0..6`).
- Edge cases: `0`->`1`, `1`->`2`, `101`->`3`, `105`->`4`, `113`->`5`, `276`->`6`; `9` (PPP), `277` -> `0`.

## arm64

Classify common PCAP LINKTYPE/DLT values (`0..65535`): `1`=NULL/Loopback (`0`), `2`=Ethernet (`1`), `3`=Raw IP (`101`), `4`=IEEE 802.11 (`105`), `5`=Linux SLL (`113`), `6`=Linux SLL2 (`276`), else `0`.

- ABI: `x0 = lt` (`u16`) -> `x0 = kind` (`0..6`).
- Edge cases: `0`->`1`, `1`->`2`, `101`->`3`, `105`->`4`, `113`->`5`, `276`->`6`; `9` (PPP), `277` -> `0`.
