# Changelog

## 0.10.0

<!-- release:start -->

### Features

- `zero` is one binary that serves the project commands and the leaf commands `verify-leaf`, `run-leaf` and `trace-leaf` ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero create` writes a project and publishes its first revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero observe` reads a range, its capacity and the receipt digest ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero edit` replaces bytes in a range and verifies the result before it publishes the revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero test` verifies every range and runs its public cases ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero revisions` lists the stored revisions, and `zero rollback` points a project at an earlier one ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero receipt` checks the current receipt against the project's artifacts ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- The v1 artifact contract defines a program as hex bytes plus an intent file, with no compiler, assembler or linker ([#461](https://github.com/vercel-labs/zerolang/pull/461))
- The leaf verifier reads a leaf's control-flow graph once, with interval bounds and flag facts, and refuses a leaf that breaks a rule ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- Leaves run in an isolated guest with capped limits, after the verifier accepts them ([#453](https://github.com/vercel-labs/zerolang/pull/453))
- The artifact contract documents the host command surface ([#465](https://github.com/vercel-labs/zerolang/pull/465))

### Fixes

- Flag facts keep byte-half identity, so a high-byte read no longer clears a fact it should keep ([#460](https://github.com/vercel-labs/zerolang/pull/460))
- The verifier keeps operand widths and signed bounds through partial writes and narrow counters ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- The install script resolves a relative `ZEROLANG_PREFIX` before it changes directory ([#452](https://github.com/vercel-labs/zerolang/pull/452))

### Documentation and site

- The docs site describes what runs today, with a getting-started path and a measurements page ([#452](https://github.com/vercel-labs/zerolang/pull/452), [#464](https://github.com/vercel-labs/zerolang/pull/464))
- Every leaf example in the docs runs as a test ([#457](https://github.com/vercel-labs/zerolang/pull/457))
- The README states what a zerolang program is and what the verifier accepts ([#451](https://github.com/vercel-labs/zerolang/pull/451))
- The homepage has a new headline and subtitle, and the README badges are restored ([#466](https://github.com/vercel-labs/zerolang/pull/466), [#462](https://github.com/vercel-labs/zerolang/pull/462))
- The docs site uses Vercel Labs style social images ([#468](https://github.com/vercel-labs/zerolang/pull/468), [#471](https://github.com/vercel-labs/zerolang/pull/471))

### Builds and releases

- The release builds the binaries for Linux x64 and arm64 on glibc and musl, macOS arm64 and x64 and Windows x64, plus the static Linux guest helper, and publishes `CHECKSUMS.txt` beside them ([#467](https://github.com/vercel-labs/zerolang/pull/467))

### Contributors

- @ctate
- @Railly

New contributors: @Railly made their first contribution in [#433](https://github.com/vercel-labs/zerolang/pull/433).

<!-- release:end -->
