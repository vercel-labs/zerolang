# Proof Card: sys-arm64/getdents64@0.0.0

## Artifact

- Routine: `sys-arm64/getdents64@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 12 bytes (3 instructions)
- Code SHA-256: `sha256:0a6fff9276c40ead9a0f70bfae6b099f61dc8182b5fd937e5221a42a2b8635cb`
- Stack usage: 0 bytes
- Public test cases: 1

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
