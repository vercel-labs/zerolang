# Proof Card: sys-arm64/exit@0.0.0

## Artifact

- Routine: `sys-arm64/exit@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 12 bytes (3 instructions)
- Code SHA-256: `sha256:1933f1f40b414a9ff84a71c587fb51a4e8498b66bf0923021687774de0d7f63e`
- Stack usage: 0 bytes
- Public test cases: 3

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
