# Proof Card: sys/newfstatat@0.0.0

## Artifact

- Routine: `sys/newfstatat@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `audited_syscall_primitive`
- Code size: 11 bytes (4 instructions)
- Code SHA-256: `sha256:011f161675ed10a135517ab1082ecbd13c37e7fe042a1aca183774c1c95a8352`
- Stack usage: 0 bytes
- Public test cases: 3

## Verification

- Schema and bundle SHA-256 seal validated via `zerolang-eval catalog validate --dir`.
- Hand-written bytes cross-checked with `objdump -D -b binary -m i386:x86-64 -M intel`.
- Executed directly in an isolated Linux x86-64 guest process (`PROT_READ|PROT_EXEC` between `PROT_NONE` guard pages, `PR_SET_NO_NEW_PRIVS`, seccomp-bpf allowlist, rlimits) across all public test cases.
- Unforkable primitive (`audited_syscall_primitive`): not run through `verify-leaf` because raw `syscall` (`0f 05`) is reserved for audited primitives.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
