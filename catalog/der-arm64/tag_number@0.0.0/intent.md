# der-arm64/tag_number@0.0.0

Extract the 5-bit X.690 §8.1.2 ASN.1 low-tag number (`tag & 0x1f`, `0..31`; `31` indicates high-tag-number form).

- ABI: `x0 = tag` (`0..255`) -> `x0 = num` (`0..31`).
- Edge cases: `0x02` (INTEGER) -> `2`; `0x30` (SEQUENCE) -> `16`; `0xa3` -> `3`; `0x1f` (high-tag) -> `31`.
