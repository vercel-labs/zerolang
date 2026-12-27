# path-arm64/join_sep_needed@0.0.0

Return `1` if joining another relative component onto `[base, base + len)` requires inserting a `'/'` (`0x2F`) separator (`len > 0` and `base[len - 1] != '/'`), else `0`.

- ABI: `x0 = base` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = needed` (`0 | 1`).
- Edge cases: `""` -> `0`; `"/"` -> `0`; `"a/"` -> `0`; `"a"` -> `1`; `"/usr/bin"` -> `1`; `"/usr/bin/"` -> `0`.
