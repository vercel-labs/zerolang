# der/oid_first_arc@0.0.0

Decode the first octet `b` (`0..255`) of an X.690 §8.19.4 DER OBJECT IDENTIFIER into `(arc0 << 8) | arc1`:
- `0..39` -> `arc0 = 0`, `arc1 = b` (`0x0000..0x0027`)
- `40..79` -> `arc0 = 1`, `arc1 = b - 40` (`0x0100..0x0127`)
- `80..255` -> `arc0 = 2`, `arc1 = b - 80` (`0x0200..0x02af`)

Pure leaf, 0 stack bytes.
