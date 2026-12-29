# sys/write_all@0.0.0

## x86_64

## Behavior

Writes all `count` bytes from `buf` to `fd` by looping over Linux x86-64 `write(2)` (`__NR_write = 1`):

- If `count == 0`, returns `0` immediately without issuing a syscall.
- On positive `rax` (`n > 0`): advances `buf += n`, `remaining -= n`, `total += n`, and loops until `remaining == 0`.
- On `-EINTR` (`rax == -4`): retries the syscall with the remaining slice.
- On any other negative errno (`rax < 0`, `rax != -4`): stops and returns that negative errno in `rax`.
- On zero return (`rax == 0`) while `remaining > 0`: stops and returns `-EIO` (`-5`) rather than spinning without progress.
- On completion (`remaining == 0`): returns total bytes written (`original count`) in `rax`.

## Non-goals

- Does not poll or wait on `-EAGAIN`/`-EWOULDBLOCK` for non-blocking descriptors; returns `-11` directly.

## Limits and rulings

- Ruling on stalled zero-byte write: returning `-EIO` (`-5`) guarantees callers never observe a silent short write as success and guarantees forward progress on non-interrupted iterations.
- Immutable syscall primitive (`audited_syscall_primitive`). Uses zero stack bytes and preserves `rdi` and all callee-saved registers.

## arm64

Write all `count` bytes from `buf` to file descriptor `fd` via repeated Linux AArch64 `write` (`SYS_write = 64`) syscalls, retrying `-EINTR` (`-4`) and returning `-EIO` (`-5`) on zero-length progress.
