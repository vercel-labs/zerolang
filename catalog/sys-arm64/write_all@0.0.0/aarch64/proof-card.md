# Proof Card: sys-arm64/write_all@0.0.0

## Artifact

- Routine: `sys-arm64/write_all@0.0.0`
- Target: `linux-aarch64`
- Verification mode: `audited_syscall_primitive`
- Code size: 80 bytes (20 instructions)
- Code SHA-256: `sha256:31508bb4cbcd4844f327ded5f4d560401dd61400612b55df798dd26e3013ebb5`
- Stack usage: 0 bytes
- Public test cases: 0

## Verification

- Schema and bundle SHA-256 seal validated via `zero catalog validate --dir`.
- Verified via `zero catalog verify --dir` with dual AArch64 decoders (`decode-arm64.ts` and `builtin-arm64`).
- Unforkable primitive (`audited_syscall_primitive`): `svc #0` is permitted only inside audited catalog ranges.
