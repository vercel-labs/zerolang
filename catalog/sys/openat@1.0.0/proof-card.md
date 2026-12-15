# Proof Card: sys/openat@1.0.0

## Artifact

- Routine: `sys/openat@1.0.0`
- Target: `linux-x86_64`
- Verification mode: `audited_syscall_primitive`
- Code size: 11 bytes (4 instructions)
- Code SHA-256: `sha256:28ea871fdc0f8d02022dfdffa4a8a9599a899c18cdef73427c6a2c1481eb8ebd`
- Stack usage: 0 bytes
- Public test cases: 3

## Verification

- Schema and bundle SHA-256 seal validated via `zerolang-eval catalog validate --dir`.
- Hand-written bytes cross-checked with `objdump -D -b binary -m i386:x86-64 -M intel`.
- Executed directly in an isolated Linux x86-64 guest process (`PROT_READ|PROT_EXEC` between `PROT_NONE` guard pages, `PR_SET_NO_NEW_PRIVS`, seccomp-bpf allowlist, rlimits) across all public test cases.
- Unforkable primitive (`audited_syscall_primitive`): not run through `verify-leaf` because raw `syscall` (`0f 05`) is reserved for audited primitives.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
