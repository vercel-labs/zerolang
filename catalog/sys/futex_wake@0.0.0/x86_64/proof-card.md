# Proof Card: sys/futex_wake@0.0.0

## Artifact

- Routine: `sys/futex_wake@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `audited_syscall_primitive`
- Code size: 28 bytes (11 instructions)
- Code SHA-256: `sha256:9801301a241bc54ca0855cca2d5693b7897706960175c2ed6ec31ee8c3ebeb28`
- Stack usage: 0 bytes
- Public test cases: 5

## Verification

- Schema and bundle SHA-256 seal validated with `zero catalog validate --dir`, which checks all 7 sealed files, the `code_bytes` length, and the `code_sha256` identity.
- `zero catalog verify --dir` returns `audited-syscall-verified` with 11 decoded instructions, and both in-process decoders agree on every instruction boundary, length, class, and operand.
- `zero fmt --check` reports the source in canonical form, and the byte-offset rulers in `x86_64.hex` match the bytes, with 0 problems from the ruler and branch-target check.
- Hand-written bytes disassembled with `objdump -D -b binary -m i386:x86-64 -M intel`. The listing matches the comments: `test esi,esi`, `je 0x19`, `mov edx,esi`, `mov esi,0x1`, `xor r10d,r10d`, `xor r8d,r8d`, `mov eax,0xca`, `syscall`, `ret`, `xor eax,eax`, `ret`.
- Executed from a helper process that mapped the bytes `PROT_READ | PROT_EXEC` and called them with the contract ABI. The guest helper's leaf allowlist carries no `futex`, so this run used the harness rather than `guest-exec`. Measured results:
  - with no waiter the call returns 0.
  - an address at word + 2 returns `-22` (`-EINVAL`), the kernel error passed through unchanged.
  - `count = 0` with one blocked waiter returns 0 and the waiter stays asleep. A following `count = 1` returns 1 and the waiter leaves with 0. The same bytes without the zero-count branch return 1 and wake the waiter.
  - with three waiters blocked on the same word, `count = 1` returns 1 and 2 waiters stay asleep, then `count = 2` returns 2 and no waiter stays asleep.
- Not measured: `-EFAULT`, `-ENOSYS` and unaligned-address handling beyond the `-22` case.
- Not run through `verify-leaf`: raw `syscall` (`0f 05`) is reserved for audited primitives.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
