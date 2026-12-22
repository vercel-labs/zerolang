# Proof Card: sys-arm64/spawn_worker@0.0.0

## Artifact

- Routine: `sys-arm64/spawn_worker@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 204 bytes (51 instructions)
- Code SHA-256: `sha256:f8ceea9d1b8f6f66f1dee9123bde5f236a1ee3a5e9b28168373c7c7d415109a9`
- Stack usage: 32 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
