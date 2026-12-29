# Proof Card: sys-arm64/futex_wake@0.0.0

## Artifact

- Routine: `sys-arm64/futex_wake@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 44 bytes (11 instructions)
- Code SHA-256: `sha256:801854c2b06b3f37dfa9540d74885425c33c895453aaf9e80fea8ad0ce359bdc`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
