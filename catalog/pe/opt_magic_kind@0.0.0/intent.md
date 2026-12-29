# pe/opt_magic_kind@0.0.0

## x86_64

Classify a PE Optional Header `Magic` (`u16`): `1`=PE32 (`0x010b`), `2`=PE32+ (`0x020b`), `3`=ROM (`0x0107`), else `0`.

- ABI: `rdi = m` (`u16`) -> `rax = kind` (`0..3`).
- Edge cases: `0x010b`->`1`, `0x020b`->`2`, `0x0107`->`3`; `0`, `0x010c`->`0`.

## arm64

Classify a PE Optional Header `Magic` (`u16`): `1`=PE32 (`0x010b`), `2`=PE32+ (`0x020b`), `3`=ROM (`0x0107`), else `0`.

- ABI: `x0 = m` (`u16`) -> `x0 = kind` (`0..3`).
- Edge cases: `0x010b`->`1`, `0x020b`->`2`, `0x0107`->`3`; `0`, `0x010c`->`0`.
