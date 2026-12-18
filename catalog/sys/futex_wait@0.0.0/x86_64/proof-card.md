# Proof Card: sys/futex_wait@0.0.0

## Artifact

- Routine: `sys/futex_wait@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `audited_syscall_primitive`
- Code size: 18 bytes (7 instructions)
- Code SHA-256: `sha256:4e283207aeca712d55ed8871fd9df030640d85a256f086337ffb7fcc59d785ae`
- Stack usage: 0 bytes
- Public test cases: 5

## Verification

- Schema and bundle SHA-256 seal validated with `zero catalog validate --dir`, which checks all 7 sealed files, the `code_bytes` length, and the `code_sha256` identity.
- `zero catalog verify --dir` returns `audited-syscall-verified` with 7 decoded instructions, and both in-process decoders agree on every instruction boundary, length, class, and operand.
- The byte-offset rulers in `x86_64.hex` match the bytes, with 0 problems from the ruler and branch-target check.
- Hand-written bytes disassembled with `objdump -D -b binary -m i386:x86-64 -M intel`. The listing matches the comments: `mov edx,esi`, `xor esi,esi`, `xor r10d,r10d`, `xor r8d,r8d`, `mov eax,0xca`, `syscall`, `ret`.
- Executed from a helper process that mapped the bytes `PROT_READ | PROT_EXEC` and called them with the contract ABI. The guest helper's leaf allowlist carries no `futex`, so this run used the harness rather than `guest-exec`. Measured results:
  - word 3 with expected 2 returns `-11` (`-EAGAIN`).
  - an address at word + 1 returns `-22` (`-EINVAL`).
  - the caller sleeps in state `S` while the word matches, then returns 0 after `sys/futex_wake@0.0.0` wakes it.
  - a `SIGUSR1` handler installed without `SA_RESTART` ends the wait with `-4` (`-EINTR`).
  - of two waiters, one wake returns 1, one waiter stays asleep, and a second wake returns the other.
- Not run through `verify-leaf`: raw `syscall` (`0f 05`) is reserved for audited primitives.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
