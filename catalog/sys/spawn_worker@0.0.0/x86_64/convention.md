# sys/spawn_worker@0.0.0

Linux x86-64 guarded worker thread starter (`__NR_mmap = 9`, `__NR_munmap = 11`, `__NR_clone = 56`).

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable, edits refused with `immutable-syscall-range`)
- Code size: 247 bytes
- Side-effect class: `syscall:clone`
- Stack bytes: 32 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `worker` | `int` | u64 entry address, range [4096, profile.max_tracked] |
| `rsi` | `arg` | `int` | u64, range [0, profile.max_u64] |
| `rdx` | `stack_bytes` | `int` | u64 stack request, range [4096, 1048576] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `tid` | `int` | i64 thread id, range [-4095, 4194304] |

## Register Partition

- Clobbers: `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r11`, `flags`
- Preserves: `rbx`, `rsp`, `rbp`, `r12`, `r13`, `r14`, `r15`

## Frame

The routine reserves 32 bytes on the caller's stack and releases them before it returns in the parent. The four words hold the worker address, the argument, the page-rounded stack length, and the base address of the reservation.

| Offset | Contents |
| --- | --- |
| `[rsp+0]` | `worker` |
| `[rsp+8]` | `arg` |
| `[rsp+16]` | page-rounded `stack_bytes` |
| `[rsp+24]` | reservation base |

## Child Stack

| Offset from `usable_end` | Contents |
| --- | --- |
| `-32` | `worker` entry, consumed by the child's `ret` |
| `-24` | `arg`, loaded into `rdi` by the child, then cleared |
| `-16` | zero, the address a returning worker would jump to |
| `-8` | unused |

## Syscalls

| Offset | Syscall | Arguments |
| --- | --- | --- |
| `0x41` | `mmap` | `rdi = 0`, `rsi = rounded + 8192`, `rdx = 0` (`PROT_NONE`), `r10 = 0x4022`, `r8 = -1`, `r9 = 0` |
| `0x77` | `mmap` | `rdi = base + 4096`, `rsi = rounded`, `rdx = 3` (`PROT_READ \| PROT_WRITE`), `r10 = 0x4032`, `r8 = -1`, `r9 = 0` |
| `0xb9` | `clone` | `rdi = 0x50f00`, `rsi = usable_end - 32`, `rdx = 0`, `r10 = 0`, `r8 = 0` |
| `0xea` | `munmap` | `rdi = base`, `rsi = rounded + 8192` (second-map failure path only) |

`0x4022` is `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE`. `0x4032` adds `MAP_FIXED`. `0x50f00` is `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM`.
