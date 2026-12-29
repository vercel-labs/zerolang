# sys/spawn_worker@0.0.0

## x86_64

## Behavior

Starts one thread that runs `worker` in the caller's address space, on a stack this routine maps with a guard page at each end.

The steps run in this order.

1. `stack_bytes` is rounded up to a page multiple, and `rounded + 8192` bytes are reserved with `mmap(NULL, rounded + 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)`.
2. The middle `rounded` bytes are mapped at `base + 4096` with `PROT_READ | PROT_WRITE` and `MAP_FIXED` over the reservation. The first and last pages of the reservation stay `PROT_NONE`, so the thread stack has a guard page above its top and a guard page below the lowest address it can reach.
3. Three 8-byte words are written 32 bytes below the top of the usable area: the `worker` entry, the `arg` value, and zero.
4. `clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, usable_end - 32, NULL, NULL, 0)` runs. The flags value is `0x50f00`.
5. The parent returns with the new thread id in `rax`.
6. The child loads `arg` into `rdi` and clears the saved `arg` word. It then returns into `worker`, so the worker starts at the address the caller passed, with the caller's argument in `rdi`, and with `rsp = usable_end - 24`. That stack pointer is 16-byte aligned plus 8, the alignment a System V function entry has.

The worker owns the thread once it starts. It ends the thread with `exit(60)` from `sys/exit@0.0.0`, which ends that thread and leaves the other threads running. `exit_group(231)` ends every thread in the process.

## Non-goals

- No join. The thread is created without `CLONE_CHILD_CLEARTID` and without `set_tid_address`, so nothing wakes a joiner and the caller must synchronise through `sys/futex_wait@0.0.0` and `sys/futex_wake@0.0.0` on a word it owns.
- No thread-local storage, no signal mask setup, no scheduling attributes, no stack reuse.
- Does not free the stack. It lives until the thread exits, or until the caller unmaps it with `munmap` after the thread is gone.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`). Editing the range inside a program is refused with `immutable-syscall-range`.
- The contract takes `worker` as a `u64` address rather than as a pointer parameter. The contract schema names memory regions for pointer parameters, and a code address is in none of them, so the verifier checks the range and not a region.
- The entry is reached with `ret` from a prepared stack word. The catalog profile refuses indirect jumps and calls, and an audited primitive may not contain a relay through generated code, so the return instruction is the only encoding that enters an address the caller supplied.
- `CLONE_THREAD` requires `CLONE_SIGHAND`, and both are in the flag set. The new thread shares the address space, the file table, the signal handlers and the semaphore undo list with the caller.
- The worker must not return. The word it would return to is zero, so a worker that returns faults at address 0 instead of running on into unverified bytes.
- If the second `mmap` fails, the routine unmaps the reservation and returns `-12` (`-ENOMEM`). A failure of the first `mmap` returns the kernel's code and leaves nothing mapped.
- A failure of `clone` returns the kernel's code. The mapped stack is not unmapped in that case, because another thread may already hold it.
- The contract allows `stack_bytes` in `[4096, 1048576]`. A caller asks for at least the total stack budget the thread will use, and the routine rounds the request up to whole pages.
- Termination is `os_blocking`, the kind every audited syscall bundle declares, because `mmap`, `munmap` and `clone` enter the kernel.

## arm64

Allocate a guard-bracketed worker stack with `mmap` (`SYS_mmap = 222`) and spawn a worker thread with `clone` (`SYS_clone = 220`), releasing the reservation via `munmap` (`SYS_munmap = 215`) on failure.
