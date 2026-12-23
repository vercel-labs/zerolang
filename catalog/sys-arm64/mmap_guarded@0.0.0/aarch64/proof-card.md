# Proof Card: sys-arm64/mmap_guarded@0.0.0

## Artifact

- Routine: `sys-arm64/mmap_guarded@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 28 bytes (7 instructions)
- Code SHA-256: `sha256:b85c74f39eea8cb97c0c77ae74d0d727bb798aa23afcc02c4fa9fc8e857e30fa`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
