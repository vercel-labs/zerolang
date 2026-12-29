# HOL4 / CakeML Certified Proof Checker (`zero-hol-check`)

`formal/hol4/zeroHolCheckScript.sml` specifies the end-to-end soundness contract for
the external single-executable proof checker invoked by `src/verify/mechanized-cert.ts`
and `src/verify/external-proof-checker.ts`.

## Honesty Invariant (`mechanized_certified` vs `kernel_checked`)

- `mechanized_certified:<fragment_id>` is emitted **only** when the pinned lockfile
  (`zerolang-hol-checker-lock-v1`) declares `checker_origin: "hol4_cakeml_compiled"` with
  a compiled `cake_lpr` or `cake_lsr` executable, pinned `hol4_commit`, `cakeml_commit`,
  `basis_ffi_sha256`, `binary_sha256`, and matching fragment `theory_digest`, and every VC
  passes `runExternalProofChecker` with `allowCache: false` and exact `"VERIFIED"` stdout.
- Unproved native binaries (such as the standalone C reference checker `native/lrat-check.c`
  built with `checker_origin: "unproved_native"`) are restricted to `kernel_checked` and
  fail closed whenever `requireMechanizedCertified: true`.

## Reproducible Build & Lockfile Generation

1. Build `cake_lpr` (or `cake_lsr`) from pinned HOL4 + CakeML commits against the pinned
   `basis_ffi.c` outside any producer-writable repository root.
2. Generate the signed/pinned lockfile with:

```sh
node scripts/build-hol-check.ts \
  --mode hol4-lock \
  --binary /opt/zerolang-trust/zero-hol-check \
  --basis-ffi /opt/zerolang-trust/basis_ffi.c \
  --backend cake_lpr \
  --hol4-commit <40-hex> \
  --cakeml-commit <40-hex> \
  --lock-out /opt/zerolang-trust/zero-hol-check.lock.json
```

3. For local `kernel_checked` native LRAT replay (never `mechanized_certified`):

```sh
node scripts/build-hol-check.ts \
  --mode native-ref \
  --out /tmp/zerolang-trust/lrat-check \
  --lock-out /tmp/zerolang-trust/lrat-check.lock.json
```
