# Proof Card: sys-arm64/munmap@0.0.0

## Artifact

- Routine: `sys-arm64/munmap@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 12 bytes (3 instructions)
- Code SHA-256: `sha256:0bdb6f2fe6c8aab24f12e7d6f0045c356a12a4913ea3c50ed2c9257bc1c38135`
- Stack usage: 0 bytes
- Public test cases: 1

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
