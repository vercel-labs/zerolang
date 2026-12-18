# Proof Card: sys/spawn_worker@0.0.0

## Artifact

- Routine: `sys/spawn_worker@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `audited_syscall_primitive`
- Code size: 247 bytes (60 instructions)
- Code SHA-256: `sha256:c9dc44feb73703267b2c5157e2183f0b71702d1902e541e5589a173c8f08bcda`
- Stack usage: 32 bytes
- Public test cases: 5

## Verification

- Schema and bundle SHA-256 seal validated with `zero catalog validate --dir`, which checks all 7 sealed files, the `code_bytes` length, and the `code_sha256` identity.
- `zero catalog verify --dir` returns `audited-syscall-verified` with 60 decoded instructions, and both in-process decoders agree on every instruction boundary, length, class, and operand.
- The byte-offset rulers in `x86_64.hex` match the bytes, and every branch target lands on a decoded instruction boundary. The ruler and branch-target check reports 0 problems.
- Hand-written bytes disassembled with `objdump -D -b binary -m i386:x86-64 -M intel`. The listing matches the syscall table in `convention.md`: `mmap` at `0x41`, `mmap` at `0x77`, `clone` at `0xb9`, `munmap` at `0xea`.
- Executed from a helper process that mapped the bytes `PROT_READ | PROT_EXEC` and called them with the contract ABI. The guest helper's leaf allowlist carries no `clone`, so this run used the harness rather than `guest-exec`. Measured results:
  - a worker that adds 1 to the word its argument points at runs once against a 4096-byte request, and the parent receives a positive thread id.
  - two spawns run two workers, and the word reaches 2.
  - a 5000-byte request maps one `rw-p` range of 8192 bytes whose two neighbours are `---p`, one page each.
  - a 4096-byte request maps one `rw-p` range of 4096 bytes with the same two guards.
  - the worker's first instruction runs with `rsp & 15 == 8`.
  - a worker that returns ends its process with `SIGSEGV`, the zero return target.
  - a worker that walks down its stack faults in the lower guard page, with `SIGSEGV`.
- Not measured: the two `mmap` failure paths and the `clone` failure path. Each needs a forced allocation or clone failure, and no test here produces one.
- Not run through `verify-leaf`: raw `syscall` (`0f 05`) is reserved for audited primitives.

## Benchmarks

Baseline comparisons against `pthread_create` (`clang -O3`) and `std::thread` (`rustc -O3`) are pending the catalog benchmark harness.
