# b58-arm64/is_valid@0.0.0

Return `1` if every byte in `[buf, buf + len)` belongs to the Bitcoin Base58 alphabet (`[1-9A-HJ-NP-Za-km-z]`), else `0` (vacuously `1` on empty).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `1`; `"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"` -> `1`; `"QmHash"` -> `1`; `"0abc"`, `"Oabc"`, `"Iabc"`, `"labc"` -> `0`.
