# der/tag_class@0.0.0

## x86_64

Extract the 2-bit X.690 §8.1.2 ASN.1 tag class (`tag >> 6`, `0..3`: `0`=Universal, `1`=Application, `2`=Context-Specific, `3`=Private).

- ABI: `rdi = tag` (`0..255`) -> `rax = cls` (`0..3`).
- Edge cases: `0x30` (SEQUENCE) -> `0`; `0x60` -> `1`; `0xa0` ([0] EXPLICIT) -> `2`; `0xc0` -> `3`.

## arm64

Extract the 2-bit X.690 §8.1.2 ASN.1 tag class (`tag >> 6`, `0..3`: `0`=Universal, `1`=Application, `2`=Context-Specific, `3`=Private).

- ABI: `x0 = tag` (`0..255`) -> `x0 = cls` (`0..3`).
- Edge cases: `0x30` (SEQUENCE) -> `0`; `0x60` -> `1`; `0xa0` ([0] EXPLICIT) -> `2`; `0xc0` -> `3`.
