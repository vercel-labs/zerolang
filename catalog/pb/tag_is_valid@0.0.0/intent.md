# pb/tag_is_valid@0.0.0

## x86_64

Return `1` if `tag` (`u32`) is a valid Protocol Buffers field tag: wire type in `0..5`, field number `>= 1`, and field number outside the reserved `19000..19999` range; else `0`.

- ABI: `rdi = tag` (`u32`) -> `rax = valid` (`0 | 1`).
- Edge cases: field `1` wire `0` -> `1`; field `18999` -> `1`; field `19000` / `19999` -> `0`; field `20000` -> `1`; field `0` -> `0`; wire type `6` or `7` -> `0`.

## arm64

Return `1` if `tag` (`u32`) is a valid Protocol Buffers field tag: wire type in `0..5`, field number `>= 1`, and field number outside the reserved `19000..19999` range; else `0`.

- ABI: `x0 = tag` (`u32`) -> `x0 = valid` (`0 | 1`).
- Edge cases: field `1` wire `0` -> `1`; field `18999` -> `1`; field `19000` / `19999` -> `0`; field `20000` -> `1`; field `0` -> `0`; wire type `6` or `7` -> `0`.
