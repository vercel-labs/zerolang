# elf/type_kind@0.0.0

## x86_64

Classify ELF `e_type` (`0..65535`): `1`=ET_REL, `2`=ET_EXEC, `3`=ET_DYN, `4`=ET_CORE, else `0` (ET_NONE or OS/proc-specific).

- ABI: `rdi = et` (`u16`) -> `rax = kind` (`0..4`).
- Edge cases: `0`->`0`; `1..4`->`1..4`; `5`, `0xfe00` (ET_LOOS) -> `0`.

## arm64

Classify ELF `e_type` (`0..65535`): `1`=ET_REL, `2`=ET_EXEC, `3`=ET_DYN, `4`=ET_CORE, else `0` (ET_NONE or OS/proc-specific).

- ABI: `x0 = et` (`u16`) -> `x0 = kind` (`0..4`).
- Edge cases: `0`->`0`; `1..4`->`1..4`; `5`, `0xfe00` (ET_LOOS) -> `0`.
