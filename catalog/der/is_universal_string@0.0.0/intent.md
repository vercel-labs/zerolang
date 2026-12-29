# der/is_universal_string@0.0.0

## x86_64

Return `1` if `tag` (`0..255`) is a primitive Universal ASN.1 character string tag (`0x0c` UTF8String, `0x12` NumericString, `0x13` PrintableString, `0x16` IA5String, `0x1e` BMPString), else `0`.

- ABI: `rdi = tag` (`0..255`) -> `rax = is_str` (`0 | 1`).
- Edge cases: `0x0c`, `0x12`, `0x13`, `0x16`, `0x1e` -> `1`; `0x04` (OCTET STRING), `0x2c` (constructed UTF8), `0x30` (SEQUENCE) -> `0`.

## arm64

Return `1` if `tag` (`0..255`) is a primitive Universal ASN.1 character string tag (`0x0c` UTF8String, `0x12` NumericString, `0x13` PrintableString, `0x16` IA5String, `0x1e` BMPString), else `0`.

- ABI: `x0 = tag` (`0..255`) -> `x0 = is_str` (`0 | 1`).
- Edge cases: `0x0c`, `0x12`, `0x13`, `0x16`, `0x1e` -> `1`; `0x04` (OCTET STRING), `0x2c` (constructed UTF8), `0x30` (SEQUENCE) -> `0`.
