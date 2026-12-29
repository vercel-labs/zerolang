# sys/mmap@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `mmap(2)` system call (`__NR_mmap = 9`). Moves the System V 4th argument (`rcx = flags`) into `r10`, loads `eax = 9`, invokes `syscall`, and returns the mapped virtual address or negated Linux `errno` (`-4095 .. -1`, e.g., `-22` `EINVAL`, `-12` `ENOMEM`) in `rax`.

## Non-goals

- Does not allow executable mappings (`PROT_EXEC = 4`): contract restricts `prot` to `[0, 3]` (`PROT_NONE` through `PROT_READ | PROT_WRITE`) for `W^X`.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: `zerolang-contract-v1` has no pointer-or-negative-errno return union, so `mapped_addr` is declared as signed `int64` with `min = -4095`. Callers check `rax < 0` (or unsigned `rax >= -4095`) before passing the address to `arena/init@0.0.0`.

## arm64

## Behavior

Maps memory via Linux aarch64 mmap(2) (__NR_mmap = 222) with non-executable protection.

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 222 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
