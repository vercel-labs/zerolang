# Proof Card: sys-arm64/seccomp_install@0.0.0

## Artifact

- Routine: `sys-arm64/seccomp_install@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 72 bytes (18 instructions)
- Code SHA-256: `sha256:42c7d313019a20034e62b7fe9ee79287dd11201a3f44f973244a172ec20b5af6`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
