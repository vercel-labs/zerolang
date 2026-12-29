# Proof Card: sys-arm64/mprotect_guarded@0.0.0

## Artifact

- Routine: `sys-arm64/mprotect_guarded@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 52 bytes (13 instructions)
- Code SHA-256: `sha256:cc0ed9deb213b06ef1e32aa5b02bafbac6d4eb03bbe673c785a4fe4648acc8c8`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
