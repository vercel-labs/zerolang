# Proof Card: arena/alloc@0.0.0

## Artifact

- Routine: `arena/alloc@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `self_verified`
- Code size: 56 bytes (21 instructions)
- Code SHA-256: `sha256:dd55bcbe04d20359e377826a199556d72d777ffb59e3082dbe9abb75571afeea`
- Stack usage: 0 bytes
- Public test cases: 6

## Verification

- Schema and bundle SHA-256 seal validated via `zerolang-eval catalog validate --dir`.
- All instructions decoded and CFG-checked via `decodeLeaf` + `buildCfg` and dual-decoder cross-checked via `crossCheck` (`objdump`) with zero disagreements.
- Executed directly in an isolated Linux x86-64 guest process (`PROT_READ|PROT_EXEC` between `PROT_NONE` guard pages, `PR_SET_NO_NEW_PRIVS`, seccomp-bpf allowlist, rlimits) across all public test cases.
- Note: `zerolang-eval verify-leaf` currently enforces the v1 read-only input-buffer ABI and rejects non-stack memory writes; full contract-driven self-verification of `stateful_arena` routines awaits a `catalog verify` mode.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
