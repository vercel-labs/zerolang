# der/tag_is_constructed@0.0.0

## x86_64

Return `1` if the X.690 §8.1.2 ASN.1 P/C constructed bit (`(tag >> 5) & 1`) is set in `tag` (`0..255`), else `0` (primitive).

- ABI: `rdi = tag` (`0..255`) -> `rax = constructed` (`0 | 1`).
- Edge cases: `0x02` (INTEGER), `0x04` (OCTET STRING), `0x80` (IMPLICIT [0]) -> `0`; `0x30` (SEQUENCE), `0x31` (SET), `0xa0` (EXPLICIT [0]) -> `1`.

## arm64

Return `1` if the X.690 §8.1.2 ASN.1 P/C constructed bit (`(tag >> 5) & 1`) is set in `tag` (`0..255`), else `0` (primitive).

- ABI: `x0 = tag` (`0..255`) -> `x0 = constructed` (`0 | 1`).
- Edge cases: `0x02` (INTEGER), `0x04` (OCTET STRING), `0x80` (IMPLICIT [0]) -> `0`; `0x30` (SEQUENCE), `0x31` (SET), `0xa0` (EXPLICIT [0]) -> `1`.
