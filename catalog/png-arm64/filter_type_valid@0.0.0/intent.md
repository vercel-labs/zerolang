# png-arm64/filter_type_valid@0.0.0

Return `1` if `ft` (`0..255`) is a valid RFC 2083 §6 PNG scanline filter type (`0`=None, `1`=Sub, `2`=Up, `3`=Average, `4`=Paeth), else `0`.

- ABI: `x0 = ft` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0..4` -> `1`; `5`, `255` -> `0`.
