# elf/machine_arch@0.0.0

## x86_64

Classify common ELF `e_machine` (`0..65535`) values: `1`=x86 (`EM_386`=3), `2`=x86_64 (`EM_X86_64`=62), `3`=ARM (`EM_ARM`=40), `4`=AArch64 (`EM_AARCH64`=183), `5`=RISC-V (`EM_RISCV`=243), else `0`.

- ABI: `rdi = em` (`u16`) -> `rax = arch` (`0..5`).
- Edge cases: `3`->`1`, `62`->`2`, `40`->`3`, `183`->`4`, `243`->`5`; `0`, `8` (MIPS), `65535` -> `0`.

## arm64

Classify common ELF `e_machine` (`0..65535`) values: `1`=x86 (`EM_386`=3), `2`=x86_64 (`EM_X86_64`=62), `3`=ARM (`EM_ARM`=40), `4`=AArch64 (`EM_AARCH64`=183), `5`=RISC-V (`EM_RISCV`=243), else `0`.

- ABI: `x0 = em` (`u16`) -> `x0 = arch` (`0..5`).
- Edge cases: `3`->`1`, `62`->`2`, `40`->`3`, `183`->`4`, `243`->`5`; `0`, `8` (MIPS), `65535` -> `0`.
