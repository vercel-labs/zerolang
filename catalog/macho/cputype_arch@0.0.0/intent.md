# macho/cputype_arch@0.0.0

## x86_64

Classify a Mach-O `cpu_type_t` (`u32`): `1`=x86 (`7`), `2`=x86_64 (`0x01000007`), `3`=ARM (`12`), `4`=ARM64 (`0x0100000c`), `5`=ARM64_32 (`0x0200000c`), else `0`.

- ABI: `rdi = ct` (`u32`) -> `rax = arch` (`0..5`).
- Edge cases: all 5 Apple CPU types -> `1..5`; PowerPC (`18`), `0`, `0xffffffff` -> `0`.

## arm64

Classify a Mach-O `cpu_type_t` (`u32`): `1`=x86 (`7`), `2`=x86_64 (`0x01000007`), `3`=ARM (`12`), `4`=ARM64 (`0x0100000c`), `5`=ARM64_32 (`0x0200000c`), else `0`.

- ABI: `x0 = ct` (`u32`) -> `x0 = arch` (`0..5`).
- Edge cases: all 5 Apple CPU types -> `1..5`; PowerPC (`18`), `0`, `0xffffffff` -> `0`.
