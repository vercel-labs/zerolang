# pe/machine_arch@0.0.0

## x86_64

Classify a PE/COFF `Machine` field (`u16`): `1`=i386 (`0x014c`), `2`=AMD64 (`0x8664`), `3`=ARMNT (`0x01c4`), `4`=ARM64 (`0xaa64`), `5`=RISCV64 (`0x5064`), else `0`.

- ABI: `rdi = m` (`u16`) -> `rax = arch` (`0..5`).
- Edge cases: all 5 PE/COFF architectures -> `1..5`; `0` (UNKNOWN), `0x0200` (IA64) -> `0`.

## arm64

Classify a PE/COFF `Machine` field (`u16`): `1`=i386 (`0x014c`), `2`=AMD64 (`0x8664`), `3`=ARMNT (`0x01c4`), `4`=ARM64 (`0xaa64`), `5`=RISCV64 (`0x5064`), else `0`.

- ABI: `x0 = m` (`u16`) -> `x0 = arch` (`0..5`).
- Edge cases: all 5 PE/COFF architectures -> `1..5`; `0` (UNKNOWN), `0x0200` (IA64) -> `0`.
