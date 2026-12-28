# png-arm64/is_critical_chunk@0.0.0

Return `1` if `b0` (`0..255`) is an uppercase ASCII letter `'A'..'Z'` (RFC 2083 §3.3 critical PNG chunk bit-5 == 0), else `0`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = critical` (`0 | 1`).
- Edge cases: `'I'` (`IHDR`/`IDAT`/`IEND`), `'P'` (`PLTE`), `'A'`, `'Z'` -> `1`; `'t'` (`tEXt`), `'s'` (`sRGB`), `'@'`, `'['` -> `0`.
