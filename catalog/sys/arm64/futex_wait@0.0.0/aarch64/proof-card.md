# Proof Card: sys-arm64/futex_wait@0.0.0

## Artifact

- Routine: `sys-arm64/futex_wait@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 32 bytes (8 instructions)
- Code SHA-256: `sha256:b753880fe4a3407460c2c3138e90cb32424da3c9a13266a85e8b1abc768d6938`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
