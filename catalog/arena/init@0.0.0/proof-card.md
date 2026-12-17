# Proof Card: arena/init@0.0.0

## Artifact

- Routine: `arena/init@0.0.0`
- Target: `linux-x86_64`
- Verification mode: `self_verified`
- Code size: 57 bytes (18 instructions)
- Code SHA-256: `sha256:8f0e7b6f37bee7c74bf897dea12338312d3cb95038724d7fd08954e7661a7712`
- Stack usage: 0 bytes
- Public test cases: 5

## Verification

- Schema and bundle SHA-256 seal validated via `zerolang-eval catalog validate --dir`.
- All instructions decoded and CFG-checked via `decodeLeaf` + `buildCfg` and dual-decoder cross-checked via `crossCheck` (`objdump`) with zero disagreements.
- Executed directly in an isolated Linux x86-64 guest process (`PROT_READ|PROT_EXEC` between `PROT_NONE` guard pages, `PR_SET_NO_NEW_PRIVS`, seccomp-bpf allowlist, rlimits) across all public test cases.
- Note: `zerolang-eval verify-leaf` currently enforces the v1 read-only input-buffer ABI and rejects non-stack memory writes; full contract-driven self-verification of `stateful_arena` routines awaits a `catalog verify` mode.

## Benchmarks

Baseline comparisons against `clang -O3` and `rustc -O3` are pending the catalog benchmark harness.
